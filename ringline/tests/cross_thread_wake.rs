//! A runtime `Waker` woken from a thread other than the worker that polled
//! it schedules its task on that worker, as `Waker`'s `Send + Sync` contract
//! allows (main's #559 / #569, backported for RINGLINE-217).
//!
//! Every test runs its workers with `tick_timeout_us(0)`. On io_uring an idle
//! worker then blocks until something arrives, so a cross-thread wake must
//! reach it through its wake descriptor. On mio a wait lasts at most 10 ms, so
//! these tests do not show that the descriptor was written.

#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::io::Write;
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use ringline::{AsyncEventHandler, Config, ConfigBuilder, ConnCtx, RinglineBuilder};

fn config(workers: usize) -> Config {
    ConfigBuilder::new()
        .workers(workers)
        .tick_timeout_us(0)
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

/// A one-shot gate: pending until `open` is set, storing the waker of the
/// task that waits on it so another thread can wake it.
struct Gate {
    open: &'static AtomicBool,
    waker: &'static Mutex<Option<Waker>>,
}

impl Future for Gate {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        // Store the waker before reading `open`: an opener that sets `open`
        // after the read finds this waker and wakes it.
        *self.waker.lock().unwrap() = Some(cx.waker().clone());
        if self.open.load(Ordering::SeqCst) {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

fn open_gate(open: &AtomicBool, waker: &Mutex<Option<Waker>>) {
    open.store(true, Ordering::SeqCst);
    if let Some(w) = waker.lock().unwrap().take() {
        w.wake();
    }
}

/// Waits up to 10 s for `flag`.
fn wait_until(flag: &AtomicBool, what: &str) {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !flag.load(Ordering::SeqCst) {
        assert!(
            std::time::Instant::now() < deadline,
            "{what} never happened"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Wait until the woken task has run, failing instead of hanging if it never
/// does, then shut the runtime down.
fn wait_for(
    done: &AtomicBool,
    runtime: ringline::ShutdownHandle,
    handles: Vec<std::thread::JoinHandle<Result<(), ringline::Error>>>,
    what: &str,
) {
    let ran = ran_then_shut_down(done, runtime, handles);
    assert!(ran, "{what}: the woken task never ran");
}

/// Waits up to 10 s for `done`, shuts the runtime down, joins its workers,
/// and returns whether `done` was set before the shutdown.
fn ran_then_shut_down(
    done: &AtomicBool,
    runtime: ringline::ShutdownHandle,
    handles: Vec<std::thread::JoinHandle<Result<(), ringline::Error>>>,
) -> bool {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !done.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    // Read before the shutdown, which wakes the worker by itself.
    let ran = done.load(Ordering::SeqCst);
    runtime.shutdown();
    for h in handles {
        h.join().expect("worker panicked").expect("worker failed");
    }
    ran
}

// ── Woken from a thread outside the runtime ─────────────────────────

static PLAIN_OPEN: AtomicBool = AtomicBool::new(false);
static PLAIN_WAKER: Mutex<Option<Waker>> = Mutex::new(None);
static PLAIN_DONE: AtomicBool = AtomicBool::new(false);

struct WaitsForPlainThread;

impl AsyncEventHandler for WaitsForPlainThread {
    fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        Some(Box::pin(async {
            Gate {
                open: &PLAIN_OPEN,
                waker: &PLAIN_WAKER,
            }
            .await;
            PLAIN_DONE.store(true, Ordering::SeqCst);
        }))
    }
    fn on_accept(&self, _conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async {}
    }
    fn create_for_worker(_id: usize) -> Self {
        WaitsForPlainThread
    }
}

/// A standalone task woken from a plain thread runs; a wake after the worker
/// has exited is harmless.
#[test]
fn a_waker_woken_from_a_plain_thread_runs_its_task() {
    let (runtime, handles) = RinglineBuilder::new(config(1))
        .launch::<WaitsForPlainThread>()
        .expect("launch");
    std::thread::spawn(|| {
        // Let the task park first. Correct either way: `Gate` rechecks.
        std::thread::sleep(Duration::from_millis(50));
        open_gate(&PLAIN_OPEN, &PLAIN_WAKER);
    });
    wait_for(&PLAIN_DONE, runtime, handles, "plain thread");

    // The worker has exited; waking its waker again, from this thread and
    // from another, must not panic or write a closed descriptor.
    let stale = PLAIN_WAKER.lock().unwrap().take();
    if let Some(w) = stale {
        let clone = w.clone();
        std::thread::spawn(move || clone.wake()).join().unwrap();
        w.wake_by_ref();
        w.wake();
    }
}

// ── A connection task woken from a thread outside the runtime ───────

static CONN_OPEN: AtomicBool = AtomicBool::new(false);
static CONN_WAKER: Mutex<Option<Waker>> = Mutex::new(None);
static CONN_PARKED: AtomicBool = AtomicBool::new(false);
static CONN_DONE: AtomicBool = AtomicBool::new(false);

struct ConnWaitsForPlainThread;

impl AsyncEventHandler for ConnWaitsForPlainThread {
    fn on_accept(&self, _conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async {
            CONN_PARKED.store(true, Ordering::SeqCst);
            Gate {
                open: &CONN_OPEN,
                waker: &CONN_WAKER,
            }
            .await;
            CONN_DONE.store(true, Ordering::SeqCst);
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        ConnWaitsForPlainThread
    }
}

/// A connection task woken from a plain thread runs.
#[test]
fn a_connection_task_woken_from_a_plain_thread_runs() {
    let (runtime, handles) = RinglineBuilder::new(config(1))
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<ConnWaitsForPlainThread>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");
    let mut client = std::net::TcpStream::connect(addr).expect("connect");
    client.write_all(b"x").ok();
    wait_until(&CONN_PARKED, "the connection task's park");
    // Let the worker reach its blocking wait.
    std::thread::sleep(Duration::from_millis(50));
    std::thread::spawn(|| open_gate(&CONN_OPEN, &CONN_WAKER))
        .join()
        .unwrap();
    wait_for(&CONN_DONE, runtime, handles, "connection task");
    drop(client);
}

// ── Woken from another worker ───────────────────────────────────────

static PEER_OPEN: AtomicBool = AtomicBool::new(false);
static PEER_WAKER: Mutex<Option<Waker>> = Mutex::new(None);
static PEER_DONE: AtomicBool = AtomicBool::new(false);
/// Polls of worker 1's task that has the same index as worker 0's waiter.
static TWIN_POLLS: AtomicUsize = AtomicUsize::new(0);

/// Pending forever, counting its polls. Nothing wakes it, so any poll after
/// the first is a wake meant for another task.
struct CountsPolls;

impl Future for CountsPolls {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        TWIN_POLLS.fetch_add(1, Ordering::SeqCst);
        Poll::Pending
    }
}

struct WorkerWakesPeer {
    id: usize,
}

impl AsyncEventHandler for WorkerWakesPeer {
    fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        let id = self.id;
        Some(Box::pin(async move {
            // Both workers spawn one task first, so the two get the same
            // standalone index.
            if id == 0 {
                ringline::spawn(async {
                    Gate {
                        open: &PEER_OPEN,
                        waker: &PEER_WAKER,
                    }
                    .await;
                    PEER_DONE.store(true, Ordering::SeqCst);
                })
                .expect("spawn");
            } else {
                ringline::spawn(CountsPolls).expect("spawn");
                // Wait until worker 0's task has parked, then wake it from here.
                while PEER_WAKER.lock().unwrap().is_none() {
                    ringline::sleep(Duration::from_millis(5)).await;
                }
                open_gate(&PEER_OPEN, &PEER_WAKER);
                // Give a misdirected wake time to poll the twin.
                ringline::sleep(Duration::from_millis(50)).await;
            }
        }))
    }
    fn on_accept(&self, _conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async {}
    }
    fn create_for_worker(id: usize) -> Self {
        WorkerWakesPeer { id }
    }
}

/// A task woken from another worker runs, and the waking worker's task at
/// the same index is not polled for it.
#[test]
fn a_waker_woken_from_another_worker_runs_its_task() {
    let (runtime, handles) = RinglineBuilder::new(config(2))
        .launch::<WorkerWakesPeer>()
        .expect("launch");
    std::thread::sleep(Duration::from_millis(200));
    let twin_polls = TWIN_POLLS.load(Ordering::SeqCst);
    let ran = ran_then_shut_down(&PEER_DONE, runtime, handles);
    assert!(
        ran && twin_polls == 1,
        "worker 0's woken task ran: {ran}; worker 1's task at the same index \
         was polled {twin_polls} times (1 expected: nothing wakes it)"
    );
}

// ── Woken after its task has ended ──────────────────────────────────

static ENDED_WAKER: Mutex<Option<Waker>> = Mutex::new(None);
static ENDED_FIRST_DONE: AtomicBool = AtomicBool::new(false);
static ENDED_OPEN: AtomicBool = AtomicBool::new(false);
static ENDED_SECOND_WAKER: Mutex<Option<Waker>> = Mutex::new(None);
static ENDED_SECOND_PARKED: AtomicBool = AtomicBool::new(false);
static ENDED_DONE: AtomicBool = AtomicBool::new(false);

/// Stores its waker, then completes.
struct StoresWakerAndEnds;

impl Future for StoresWakerAndEnds {
    type Output = ();
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        *ENDED_WAKER.lock().unwrap() = Some(cx.waker().clone());
        Poll::Ready(())
    }
}

struct WakeAfterTaskEnds;

impl AsyncEventHandler for WakeAfterTaskEnds {
    fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        Some(Box::pin(async {
            ringline::spawn(async {
                StoresWakerAndEnds.await;
                ENDED_FIRST_DONE.store(true, Ordering::SeqCst);
            })
            .expect("spawn");
            while !ENDED_FIRST_DONE.load(Ordering::SeqCst) {
                ringline::sleep(Duration::from_millis(1)).await;
            }
            ringline::sleep(Duration::from_millis(5)).await;
            // Takes the ended task's slot, so the stale wake reaches it.
            ringline::spawn(async {
                ENDED_SECOND_PARKED.store(true, Ordering::SeqCst);
                Gate {
                    open: &ENDED_OPEN,
                    waker: &ENDED_SECOND_WAKER,
                }
                .await;
                ENDED_DONE.store(true, Ordering::SeqCst);
            })
            .expect("spawn");
        }))
    }
    fn on_accept(&self, _conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async {}
    }
    fn create_for_worker(_id: usize) -> Self {
        WakeAfterTaskEnds
    }
}

/// A wake from a plain thread for a task that has ended is harmless: at most
/// a spurious poll of a later task at the same index, which then still runs
/// when its own waker fires.
#[test]
fn a_wake_after_its_task_has_ended_is_harmless() {
    let (runtime, handles) = RinglineBuilder::new(config(1))
        .launch::<WakeAfterTaskEnds>()
        .expect("launch");
    wait_until(&ENDED_SECOND_PARKED, "the second task's park");
    std::thread::sleep(Duration::from_millis(20));
    let stale = ENDED_WAKER.lock().unwrap().take().expect("stored waker");
    std::thread::spawn(move || {
        for _ in 0..100 {
            stale.wake_by_ref();
        }
        stale.wake();
    })
    .join()
    .unwrap();
    std::thread::sleep(Duration::from_millis(20));
    assert!(
        !ENDED_DONE.load(Ordering::SeqCst),
        "the stale wake opened the later task's gate"
    );
    std::thread::spawn(|| open_gate(&ENDED_OPEN, &ENDED_SECOND_WAKER))
        .join()
        .unwrap();
    wait_for(&ENDED_DONE, runtime, handles, "task after a stale wake");
}
