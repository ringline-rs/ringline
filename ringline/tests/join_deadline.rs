//! The test helper that joins a runtime's workers fails a test whose handler
//! never requests shutdown, instead of hanging it (#447), and does not fail one
//! whose handler is still making progress.

#![allow(clippy::manual_async_fn)]

mod common;

use std::cell::Cell;
use std::future::Future;
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, Connection, RinglineBuilder};

/// A client-only handler that never requests shutdown.
struct NeverShutsDown;

impl AsyncEventHandler for NeverShutsDown {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async {}
    }
    fn create_for_worker(_id: usize) -> Self {
        NeverShutsDown
    }
}

fn launch() -> (
    ringline::Runtime,
    Vec<std::thread::JoinHandle<Result<(), ringline::Error>>>,
) {
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .max_connections(16)
        .send_pool(16, 16384)
        .blocking_threads(0)
        .resolver_threads(0)
        .spawner_threads(0)
        .build()
        .expect("valid config");
    RinglineBuilder::new(config)
        .launch::<NeverShutsDown>()
        .expect("launch")
}

#[test]
#[should_panic(expected = "exited, so shutdown was never requested")]
fn workers_that_never_exit_fail_the_test() {
    let (runtime, handles) = launch();
    common::join_workers_within(&runtime, handles, Duration::from_millis(200));
}

/// Workers that run for three times the limit do not fail the test while the
/// progress value keeps changing. The closure changes it on every call, so a
/// slow machine cannot make it look stalled.
#[test]
fn progress_extends_the_deadline() {
    let limit = Duration::from_millis(200);
    let (runtime, handles) = launch();
    let start = Instant::now();
    let calls = Cell::new(0);
    common::join_workers_progressing(&runtime, handles, limit, || {
        if start.elapsed() >= 3 * limit {
            runtime.shutdown();
        }
        calls.set(calls.get() + 1);
        calls.get()
    });
    assert!(start.elapsed() >= 3 * limit);
}
