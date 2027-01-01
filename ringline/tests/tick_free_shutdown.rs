//! With no tick timeout, a worker blocks until a completion arrives, so a
//! shutdown request must not be lost on the way to the blocking wait.

#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Poll, Waker};
use std::time::Duration;

use ringline::{AsyncEventHandler, ConfigBuilder, ConnCtx, RinglineBuilder, ShutdownHandle};

struct ShutsDownAtStart;

impl AsyncEventHandler for ShutsDownAtStart {
    fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        Some(Box::pin(async {
            ringline::request_shutdown().ok();
        }))
    }
    fn on_accept(&self, _conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async {}
    }
    fn create_for_worker(_id: usize) -> Self {
        ShutsDownAtStart
    }
}

/// `request_shutdown()` from a task ends its worker.
#[test]
fn request_shutdown_ends_a_worker_with_no_tick() {
    for round in 0..20 {
        let config = ConfigBuilder::new()
            .workers(1)
            .pin_to_core(false)
            .sq_entries(64)
            .max_connections(16)
            .send_pool(16, 16384)
            .blocking_threads(0)
            .resolver_threads(0)
            .spawner_threads(0)
            .tick_timeout_us(0)
            .build()
            .expect("valid config");
        let (runtime, handles) = RinglineBuilder::new(config)
            .launch::<ShutsDownAtStart>()
            .expect("launch");
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while handles.iter().any(|h| !h.is_finished()) && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        let exited = handles.iter().all(|h| h.is_finished());
        // Free a stuck worker before failing, so the test does not hang.
        runtime.shutdown();
        for h in handles {
            let _ = h.join();
        }
        assert!(
            exited,
            "round {round}: the worker did not exit after request_shutdown"
        );
    }
}

static IN_POLL: AtomicBool = AtomicBool::new(false);

/// Sleeps inside its first poll, so a shutdown can arrive while the worker is
/// polling tasks, then stays pending.
struct BusyThenPending {
    polled: bool,
}

impl Future for BusyThenPending {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, _cx: &mut std::task::Context<'_>) -> std::task::Poll<()> {
        if !self.polled {
            self.polled = true;
            IN_POLL.store(true, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(100));
        }
        Poll::Pending
    }
}

struct BusyAtStart;

impl AsyncEventHandler for BusyAtStart {
    fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        Some(Box::pin(BusyThenPending { polled: false }))
    }
    fn on_accept(&self, _conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async {}
    }
    fn create_for_worker(_id: usize) -> Self {
        BusyAtStart
    }
}

/// `ShutdownHandle::shutdown` that arrives while the worker is polling a task ends it.
#[test]
fn runtime_shutdown_while_worker_busy_ends_it() {
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .max_connections(16)
        .send_pool(16, 16384)
        .blocking_threads(0)
        .resolver_threads(0)
        .spawner_threads(0)
        .tick_timeout_us(0)
        .build()
        .expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .launch::<BusyAtStart>()
        .expect("launch");
    while !IN_POLL.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(1));
    }
    runtime.shutdown();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while handles.iter().any(|h| !h.is_finished()) && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    let exited = handles.iter().all(|h| h.is_finished());
    // Leak a stuck worker rather than hang the test on join.
    if exited {
        for h in handles {
            let _ = h.join();
        }
    }
    assert!(
        exited,
        "the worker did not exit after ShutdownHandle::shutdown while busy"
    );
}

// ── RINGLINE-197 / RINGLINE-211: a request made while the worker is idle ──
//
// The tests above request the shutdown before the worker first waits. In
// these the worker is idle, blocked in its wait with no tick, and has 1 s to
// exit. The first three make the request from a task the worker runs after a
// timer or a cross-thread wake; the last calls `ShutdownHandle::shutdown`.
//
// Backported from main's 220b7ce6.

/// Joins `handles` if they all exit within `limit`; otherwise shuts the
/// runtime down, waits up to 5 s for them, and fails the test. Panics as soon
/// as a worker panics or returns an error.
#[track_caller]
fn join_workers_within(
    runtime: &ShutdownHandle,
    handles: Vec<std::thread::JoinHandle<Result<(), ringline::Error>>>,
    limit: Duration,
) {
    let deadline = std::time::Instant::now() + limit;
    let mut running = handles;
    while !running.is_empty() {
        let (finished, still): (Vec<_>, Vec<_>) =
            running.into_iter().partition(|h| h.is_finished());
        for h in finished {
            h.join().expect("worker panicked").expect("worker failed");
        }
        running = still;
        if running.is_empty() {
            break;
        }
        if std::time::Instant::now() >= deadline {
            runtime.shutdown();
            let grace = std::time::Instant::now() + Duration::from_secs(5);
            while !running.iter().all(|h| h.is_finished()) && std::time::Instant::now() < grace {
                std::thread::sleep(Duration::from_millis(10));
            }
            let exited = running.iter().all(|h| h.is_finished());
            panic!(
                "the workers did not exit within {limit:?}; after ShutdownHandle::shutdown they {}",
                if exited {
                    "exited"
                } else {
                    "were still running 5 s later"
                }
            );
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// A config with one tick-free worker per `workers` and small rings.
fn idle_config(workers: usize) -> ringline::Config {
    ConfigBuilder::new()
        .workers(workers)
        .pin_to_core(false)
        .sq_entries(64)
        .max_connections(16)
        .send_pool(16, 16384)
        .blocking_threads(0)
        .resolver_threads(0)
        .spawner_threads(0)
        .tick_timeout_us(0)
        .build()
        .expect("valid config")
}

/// Waits up to 10 s for `flag`.
fn wait_for(flag: &AtomicBool, what: &str) {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !flag.load(Ordering::SeqCst) {
        assert!(
            std::time::Instant::now() < deadline,
            "{what} never happened"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Pending until `go` is set, keeping its waker in `slot` (and setting
/// `parked`) so another thread can wake it.
struct WaitForGo {
    go: &'static AtomicBool,
    parked: &'static AtomicBool,
    slot: &'static Mutex<Option<Waker>>,
}

impl Future for WaitForGo {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> Poll<()> {
        if self.go.load(Ordering::SeqCst) {
            return Poll::Ready(());
        }
        *self.slot.lock().unwrap() = Some(cx.waker().clone());
        self.parked.store(true, Ordering::SeqCst);
        Poll::Pending
    }
}

/// Sets `go` and wakes the waker in `slot`.
fn release(go: &AtomicBool, slot: &Mutex<Option<Waker>>) {
    go.store(true, Ordering::SeqCst);
    if let Some(w) = slot.lock().unwrap().take() {
        w.wake();
    }
}

static TIMER_REQUESTED: AtomicBool = AtomicBool::new(false);

struct SleepsThenShutsDown;

impl AsyncEventHandler for SleepsThenShutsDown {
    fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        Some(Box::pin(async {
            ringline::spawn(async {
                ringline::sleep(Duration::from_millis(50)).await;
                ringline::request_shutdown().expect("inside the executor");
                TIMER_REQUESTED.store(true, Ordering::SeqCst);
            })
            .expect("spawn");
        }))
    }
    fn on_accept(&self, _conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async {}
    }
    fn create_for_worker(_id: usize) -> Self {
        SleepsThenShutsDown
    }
}

/// A standalone task that a timer wakes on an idle worker with no tick
/// requests the shutdown, and the worker exits within 1 s.
#[test]
fn timer_woken_task_request_shutdown_ends_idle_worker() {
    let (runtime, handles) = RinglineBuilder::new(idle_config(1))
        .launch::<SleepsThenShutsDown>()
        .expect("launch");
    wait_for(&TIMER_REQUESTED, "the request");
    join_workers_within(&runtime, handles, Duration::from_secs(1));
}

static XT_GO: AtomicBool = AtomicBool::new(false);
static XT_PARKED: AtomicBool = AtomicBool::new(false);
static XT_REQUESTED: AtomicBool = AtomicBool::new(false);
static XT_WAKER: Mutex<Option<Waker>> = Mutex::new(None);

struct WokenThenShutsDown;

impl AsyncEventHandler for WokenThenShutsDown {
    fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        Some(Box::pin(async {
            ringline::spawn(async {
                WaitForGo {
                    go: &XT_GO,
                    parked: &XT_PARKED,
                    slot: &XT_WAKER,
                }
                .await;
                ringline::request_shutdown().expect("inside the executor");
                XT_REQUESTED.store(true, Ordering::SeqCst);
            })
            .expect("spawn");
        }))
    }
    fn on_accept(&self, _conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async {}
    }
    fn create_for_worker(_id: usize) -> Self {
        WokenThenShutsDown
    }
}

/// A standalone task woken from another thread while its worker is idle
/// with no tick requests the shutdown, and the worker exits within 1 s.
#[test]
fn cross_thread_woken_task_request_shutdown_ends_idle_worker() {
    let (runtime, handles) = RinglineBuilder::new(idle_config(1))
        .launch::<WokenThenShutsDown>()
        .expect("launch");
    wait_for(&XT_PARKED, "the task's park");
    // Let the worker reach its blocking wait.
    std::thread::sleep(Duration::from_millis(100));
    release(&XT_GO, &XT_WAKER);
    wait_for(&XT_REQUESTED, "the request");
    join_workers_within(&runtime, handles, Duration::from_secs(1));
}

static XW_GO: AtomicBool = AtomicBool::new(false);
static XW_PARKED: AtomicBool = AtomicBool::new(false);
static XW_REQUESTED: AtomicBool = AtomicBool::new(false);
static XW_WAKER: Mutex<Option<Waker>> = Mutex::new(None);

/// Worker 0's task waits for worker 1's task to wake it, then requests the
/// shutdown of worker 0.
struct WokenByOtherWorker {
    id: usize,
}

impl AsyncEventHandler for WokenByOtherWorker {
    fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        if self.id == 0 {
            Some(Box::pin(async {
                ringline::spawn(async {
                    WaitForGo {
                        go: &XW_GO,
                        parked: &XW_PARKED,
                        slot: &XW_WAKER,
                    }
                    .await;
                    ringline::request_shutdown().expect("inside the executor");
                    XW_REQUESTED.store(true, Ordering::SeqCst);
                })
                .expect("spawn");
            }))
        } else {
            Some(Box::pin(async {
                ringline::spawn(async {
                    while !XW_PARKED.load(Ordering::SeqCst) {
                        ringline::sleep(Duration::from_millis(1)).await;
                    }
                    // Let worker 0 reach its blocking wait.
                    ringline::sleep(Duration::from_millis(100)).await;
                    release(&XW_GO, &XW_WAKER);
                })
                .expect("spawn");
            }))
        }
    }
    fn on_accept(&self, _conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async {}
    }
    fn create_for_worker(id: usize) -> Self {
        WokenByOtherWorker { id }
    }
}

/// A task that another worker's task wakes, on an idle worker with no tick,
/// requests the shutdown, and its worker exits within 1 s while the other
/// worker keeps running.
#[test]
fn task_woken_by_another_worker_request_shutdown_ends_idle_worker() {
    let (runtime, mut handles) = RinglineBuilder::new(idle_config(2))
        .launch::<WokenByOtherWorker>()
        .expect("launch");
    wait_for(&XW_REQUESTED, "the request");
    let deadline = std::time::Instant::now() + Duration::from_secs(1);
    while !handles[0].is_finished() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
    }
    let worker0_exited = handles[0].is_finished();
    let worker1_running = !handles[1].is_finished();
    let rest = handles.split_off(1);
    if worker0_exited {
        join_workers_within(&runtime, handles, Duration::from_secs(1));
    }
    runtime.shutdown();
    join_workers_within(&runtime, rest, Duration::from_secs(5));
    assert!(
        worker0_exited,
        "worker 0 did not exit within 1 s of its task's request_shutdown"
    );
    assert!(
        worker1_running,
        "worker 1 exited before ShutdownHandle::shutdown"
    );
}

static RT_PARKED: AtomicUsize = AtomicUsize::new(0);

struct ParksForever;

impl AsyncEventHandler for ParksForever {
    fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        Some(Box::pin(async {
            ringline::spawn(async {
                RT_PARKED.fetch_add(1, Ordering::SeqCst);
                std::future::pending::<()>().await;
            })
            .expect("spawn");
        }))
    }
    fn on_accept(&self, _conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async {}
    }
    fn create_for_worker(_id: usize) -> Self {
        ParksForever
    }
}

/// `ShutdownHandle::shutdown` while every worker is idle with no tick ends them
/// within 1 s.
#[test]
fn runtime_shutdown_ends_idle_workers_with_no_tick() {
    let (runtime, handles) = RinglineBuilder::new(idle_config(2))
        .launch::<ParksForever>()
        .expect("launch");
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while RT_PARKED.load(Ordering::SeqCst) < 2 {
        assert!(std::time::Instant::now() < deadline, "tasks never parked");
        std::thread::sleep(Duration::from_millis(1));
    }
    // Let the workers reach their blocking waits.
    std::thread::sleep(Duration::from_millis(100));
    runtime.shutdown();
    join_workers_within(&runtime, handles, Duration::from_secs(1));
}
