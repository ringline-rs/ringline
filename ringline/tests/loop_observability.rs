//! What a worker reports about its own event loop: the `loop_diag` lines it
//! logs at exit, and the `send_admission` samples it takes once a
//! millisecond. Both drivers report them.

#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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

/// `send_admission` samples taken in this process when the test started
/// [`Spinner`].
static SAMPLES_BEFORE: AtomicU64 = AtomicU64::new(0);
/// What [`Spinner`] saw when it stopped: its yields, and the samples taken
/// from the test's start to then.
static SPUN: Mutex<Option<(u64, u64)>> = Mutex::new(None);

/// Yields, so the loop iterates without waiting, for at least 50 ms and
/// until it has yielded at least eight times per sample taken (at most
/// 5 s), then reports. The io_uring driver can poll a self-woken task twice
/// in one iteration, so eight yields per sample leave at least four
/// iterations per sample on either driver.
///
/// A loaded machine can preempt the worker between most iterations, so that
/// they are a millisecond or more apart and each takes a sample; a fixed
/// spin of 50 ms then shows no gap between iterations and samples.
/// Spinning until the gap appears lets the test pass on a loaded machine: a
/// worker that samples once a millisecond reaches it once it gets the CPU
/// for a few milliseconds at a time within the 5 s cap, and one that samples
/// every iteration never does.
struct Spinner;

impl AsyncEventHandler for Spinner {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async {}
    }

    fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        Some(Box::pin(async {
            let start = Instant::now();
            let before = SAMPLES_BEFORE.load(Ordering::Acquire);
            let mut yields = 0u64;
            loop {
                let taken = samples() - before;
                let elapsed = start.elapsed();
                if elapsed >= Duration::from_secs(5)
                    || (elapsed >= Duration::from_millis(50) && yields >= 8 * taken)
                {
                    *SPUN.lock().unwrap() = Some((yields, taken));
                    break;
                }
                ringline::yield_now().await;
                yields += 1;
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
    SAMPLES_BEFORE.store(before, Ordering::Release);
    *SPUN.lock().unwrap() = None;
    let ran = run::<Spinner>(true);
    let taken = samples() - before;
    let iters = logged_iters();
    let bound = ran.as_millis() as u64 + 1;
    assert!(
        taken <= bound,
        "{taken} samples in {} ms ({iters} iterations)",
        ran.as_millis()
    );
    // In this test (no connections, so no settled sends or closes), a
    // self-woken task is polled at most twice per iteration: the io_uring
    // driver polls ready tasks again after its inline completion drain, and
    // the portable driver polls them once. The samples the task saw exclude
    // those of the idle iterations after it finished, which can each be a
    // millisecond or more apart on a loaded machine.
    let (yields, spun_samples) = SPUN.lock().unwrap().expect("the spinner reported");
    assert!(
        2 * iters >= yields,
        "{iters} iterations logged for {yields} yields"
    );
    assert!(
        yields >= 8 * spun_samples,
        "{yields} yields for {spun_samples} samples when the spinner stopped: \
         the worker sampled about once an iteration"
    );
}
