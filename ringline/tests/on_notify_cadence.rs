//! `AsyncEventHandler::on_notify` runs after the worker's wake, not on every
//! loop iteration: a worker that iterates on timers alone calls it at most a
//! few times, and a `WakeHandle::wake` from another thread calls it again.

#![allow(clippy::manual_async_fn)]
// The Ringkern backend's wait does not report a wake, so `on_notify` runs on
// every iteration there.
#![cfg(not(all(target_os = "hermit", feature = "ringkern-backend")))]

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, Connection, RinglineBuilder};

/// Timer-driven iterations the `on_start` task makes.
const SLEEPS: usize = 100;

static NOTIFIES: AtomicUsize = AtomicUsize::new(0);
static TICKS: AtomicUsize = AtomicUsize::new(0);
static SLEPT: AtomicBool = AtomicBool::new(false);

struct Counter;

impl AsyncEventHandler for Counter {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async {}
    }

    fn on_tick(&mut self) {
        TICKS.fetch_add(1, Ordering::Relaxed);
    }

    fn on_notify(&mut self) {
        NOTIFIES.fetch_add(1, Ordering::Relaxed);
    }

    fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        Some(Box::pin(async {
            for _ in 0..SLEEPS {
                ringline::sleep(Duration::from_millis(1)).await;
            }
            SLEPT.store(true, Ordering::Release);
        }))
    }

    fn create_for_worker(_id: usize) -> Self {
        Counter
    }
}

fn wait_for(what: &str, cond: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn on_notify_runs_after_a_wake_and_not_on_every_iteration() {
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .max_connections(16)
        .build()
        .expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .launch::<Counter>()
        .expect("launch");

    wait_for("the timer-driven task", || SLEPT.load(Ordering::Acquire));
    let ticks = TICKS.load(Ordering::Relaxed);
    let before = NOTIFIES.load(Ordering::Relaxed);
    assert!(
        ticks >= SLEEPS,
        "{SLEEPS} sleeps should take as many iterations, saw {ticks} ticks"
    );
    // Launch can wake the worker a few times; a timer expiry is not a wake.
    assert!(
        before < SLEEPS / 4,
        "on_notify ran {before} times in {ticks} iterations without a wake"
    );

    runtime
        .worker_wake_handle(0)
        .expect("worker 0 wake handle")
        .wake();
    wait_for("on_notify after the wake", || {
        NOTIFIES.load(Ordering::Relaxed) > before
    });

    runtime.shutdown();
    for h in handles {
        h.join().expect("worker panicked").expect("worker error");
    }
}
