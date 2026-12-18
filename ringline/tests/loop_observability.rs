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
static SLEPT: AtomicBool = AtomicBool::new(false);
/// Serializes the tests when they share a process: `run` shares `SLEPT`,
/// and a concurrent run would take the samples the other test counts.
static RUN: Mutex<()> = Mutex::new(());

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
            SLEPT.store(true, Ordering::Release);
        }))
    }

    fn create_for_worker(_id: usize) -> Self {
        Sleeper
    }
}

/// Run one worker until its `on_start` task has slept, then shut it down.
fn run(loop_diag: bool) {
    SLEPT.store(false, Ordering::Release);
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .max_connections(16)
        .loop_diag(loop_diag)
        .build()
        .expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .launch::<Sleeper>()
        .expect("launch");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !SLEPT.load(Ordering::Acquire) {
        assert!(
            Instant::now() < deadline,
            "the task never finished sleeping"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    runtime.shutdown();
    for h in handles {
        h.join().expect("worker panicked").expect("worker error");
    }
}

/// With `loop_diag` on, a worker logs its `[ringline diag]` and
/// `[ringline stall]` lines when it exits.
#[test]
fn loop_diag_logs_at_worker_exit() {
    let _run = RUN.lock().unwrap_or_else(|e| e.into_inner());
    log::set_logger(&CAPTURE).expect("set the logger");
    log::set_max_level(log::LevelFilter::Info);
    run(true);
    let logged = LOGGED.lock().unwrap();
    for prefix in ["[ringline diag] iters=", "[ringline stall] wait_ge_1ms="] {
        assert!(
            logged.iter().any(|l| l.starts_with(prefix)),
            "no line starting {prefix:?} in {logged:?}"
        );
    }
}

/// A worker that runs for 20 ms takes `send_admission` samples.
#[test]
fn send_admission_is_sampled() {
    let _run = RUN.lock().unwrap_or_else(|e| e.into_inner());
    let before = SEND_ADMISSION.value(send_admission::SAMPLES).unwrap_or(0);
    run(false);
    let after = SEND_ADMISSION.value(send_admission::SAMPLES).unwrap_or(0);
    assert!(after > before, "no sample in a 20 ms run");
}
