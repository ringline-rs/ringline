//! What a worker reports about its own event loop: the `loop_diag` lines it
//! logs at exit, and the `send_admission` samples it takes once a
//! millisecond. Both drivers report them.

#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use ringline::metrics::{SEND_ADMISSION, send_admission};
use ringline::{AsyncEventHandler, ConfigBuilder, Connection, RinglineBuilder};

/// Every message logged in this process.
static LOGGED: Mutex<Vec<String>> = Mutex::new(Vec::new());

struct Capture;

impl log::Log for Capture {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }
    fn log(&self, record: &log::Record) {
        LOGGED.lock().unwrap().push(record.args().to_string());
    }
    fn flush(&self) {}
}

static CAPTURE: Capture = Capture;
static INSTALL: std::sync::Once = std::sync::Once::new();
static DONE: AtomicBool = AtomicBool::new(false);
/// Serializes the tests when they share a process: `run` shares `DONE` and
/// `LOGGED`, and a concurrent run would take the samples another test
/// counts.
static RUN: Mutex<()> = Mutex::new(());

/// Install `CAPTURE` once per process and clear what it has captured.
fn capture_logs() {
    INSTALL.call_once(|| {
        log::set_logger(&CAPTURE).expect("set the logger");
        log::set_max_level(log::LevelFilter::Info);
    });
    LOGGED.lock().unwrap().clear();
}

/// Sleeps for about 20 ms over 20 iterations, then reports.
struct Sleeper;

impl AsyncEventHandler for Sleeper {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async {}
    }

    fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        Some(Box::pin(async {
            for _ in 0..20 {
                ringline::sleep(Duration::from_millis(1)).await;
            }
            DONE.store(true, Ordering::Release);
        }))
    }

    fn create_for_worker(_id: usize) -> Self {
        Sleeper
    }
}

/// Yields for 50 ms, so the loop iterates without waiting, then reports.
struct Spinner;

impl AsyncEventHandler for Spinner {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async {}
    }

    fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        Some(Box::pin(async {
            let end = Instant::now() + Duration::from_millis(50);
            while Instant::now() < end {
                ringline::yield_now().await;
            }
            DONE.store(true, Ordering::Release);
        }))
    }

    fn create_for_worker(_id: usize) -> Self {
        Spinner
    }
}

/// Run one worker until its `on_start` task has finished, then shut it
/// down. Returns how long the worker ran, from launch to join.
fn run<H: AsyncEventHandler + Send>(loop_diag: bool) -> Duration {
    DONE.store(false, Ordering::Release);
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .max_connections(16)
        .loop_diag(loop_diag)
        .build()
        .expect("valid config");
    let start = Instant::now();
    let (runtime, handles) = RinglineBuilder::new(config).launch::<H>().expect("launch");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !DONE.load(Ordering::Acquire) {
        assert!(Instant::now() < deadline, "the task never finished");
        std::thread::sleep(Duration::from_millis(5));
    }
    runtime.shutdown();
    for h in handles {
        h.join().expect("worker panicked").expect("worker error");
    }
    start.elapsed()
}

/// The `iters=` value of the `[ringline diag]` line logged.
fn logged_iters() -> u64 {
    let logged = LOGGED.lock().unwrap();
    let line = logged
        .iter()
        .find(|l| l.starts_with("[ringline diag] iters="))
        .unwrap_or_else(|| panic!("no [ringline diag] line in {logged:?}"));
    line["[ringline diag] iters=".len()..]
        .split_whitespace()
        .next()
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("no iteration count in {line:?}"))
}

fn samples() -> u64 {
    SEND_ADMISSION.value(send_admission::SAMPLES).unwrap_or(0)
}

/// With `loop_diag` on, a worker logs its `[ringline diag]` and
/// `[ringline stall]` lines when it exits, and the diag line counts the
/// iterations: at least one per sleep of the task.
#[test]
fn loop_diag_logs_at_worker_exit() {
    let _run = RUN.lock().unwrap_or_else(|e| e.into_inner());
    capture_logs();
    run::<Sleeper>(true);
    {
        let logged = LOGGED.lock().unwrap();
        assert!(
            logged
                .iter()
                .any(|l| l.starts_with("[ringline stall] wait_ge_1ms=")),
            "no [ringline stall] line in {logged:?}"
        );
    }
    let iters = logged_iters();
    assert!(iters >= 20, "iters={iters} for 20 sleeps");
}

/// With `loop_diag` off, a worker logs no diag line.
#[test]
fn loop_diag_off_logs_nothing() {
    let _run = RUN.lock().unwrap_or_else(|e| e.into_inner());
    capture_logs();
    run::<Sleeper>(false);
    let logged = LOGGED.lock().unwrap();
    assert!(
        !logged.iter().any(|l| l.starts_with("[ringline")),
        "a diag line was logged with loop_diag off: {logged:?}"
    );
}

/// A worker woken once a millisecond for 20 ms takes `send_admission`
/// samples through the run, not one.
#[test]
fn send_admission_is_sampled() {
    let _run = RUN.lock().unwrap_or_else(|e| e.into_inner());
    let before = samples();
    run::<Sleeper>(false);
    let taken = samples() - before;
    assert!(taken >= 5, "{taken} samples in a run of 20 sleeps of 1 ms");
}

/// A worker that iterates without waiting takes at most one sample per
/// millisecond it ran, far fewer than its iterations.
#[test]
fn send_admission_is_sampled_at_most_once_a_millisecond() {
    let _run = RUN.lock().unwrap_or_else(|e| e.into_inner());
    capture_logs();
    let before = samples();
    let ran = run::<Spinner>(true);
    let taken = samples() - before;
    let iters = logged_iters();
    let bound = ran.as_millis() as u64 + 1;
    assert!(
        taken <= bound,
        "{taken} samples in {} ms ({iters} iterations)",
        ran.as_millis()
    );
    assert!(
        iters >= 4 * taken,
        "{iters} iterations for {taken} samples: the loop did not spin"
    );
}
