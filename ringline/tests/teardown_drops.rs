//! Futures and handles owned by a connection's task do what their drop
//! promises when the connection closes and the task is dropped. That drop
//! runs outside any task poll (`Executor::remove_connection`), where the
//! driver is not reachable.
//!
//! Each test closes a "victim" connection from another connection's task (a
//! "closer"), which tears the victim down on both backends, and checks what
//! the victim's task held.

#![allow(clippy::manual_async_fn)]

use std::any::Any;
use std::cell::RefCell;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, ConnCtx, RinglineBuilder};

/// The tests share statics, so they run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

/// What the next accepted connection's task does.
static ROLE: AtomicU8 = AtomicU8::new(VICTIM);
const VICTIM: u8 = 0;
const CLOSER: u8 = 1;

/// Which scenario the worker's standalone task sets up.
static SCENARIO: AtomicU8 = AtomicU8::new(0);
const ONESHOT_SENDER: u8 = 0;
const MPSC_LAST_SENDER: u8 = 1;
const MPSC_RECEIVER: u8 = 2;

static VICTIMS_DROPPED: AtomicUsize = AtomicUsize::new(0);
static OUTCOME: Mutex<Option<String>> = Mutex::new(None);

thread_local! {
    /// What the standalone task hands to the victim's task to hold.
    static HELD: RefCell<Option<Box<dyn Any>>> = const { RefCell::new(None) };
    /// The victim connections on this worker, for a closer to close.
    static VICTIM_CONNS: RefCell<Vec<ConnCtx>> = const { RefCell::new(Vec::new()) };
}

/// Counts the victim tasks that have been dropped.
struct CountDrop;

impl Drop for CountDrop {
    fn drop(&mut self) {
        VICTIMS_DROPPED.fetch_add(1, Ordering::SeqCst);
    }
}

/// Record how the standalone task's wait ended. A wake from the victim's
/// teardown resolves it at once; without the wake it is polled again only
/// when its 5 s timeout fires.
fn record<T>(started: Instant, outcome: Result<T, ringline::Elapsed>, ok: &str) {
    let outcome = match outcome {
        Ok(_) if started.elapsed() < Duration::from_secs(2) => ok.to_string(),
        Ok(_) => format!("{ok}, seen only after {:?}", started.elapsed()),
        Err(_) => "never woken".to_string(),
    };
    *OUTCOME.lock().unwrap() = Some(outcome);
}

struct Handler;

impl AsyncEventHandler for Handler {
    fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        Some(Box::pin(async {
            let wait = Duration::from_secs(5);
            match SCENARIO.load(Ordering::SeqCst) {
                ONESHOT_SENDER => {
                    let (tx, rx) = ringline::oneshot::channel::<u32>();
                    HELD.with(|h| *h.borrow_mut() = Some(Box::new(tx)));
                    let started = Instant::now();
                    let r = ringline::timeout(wait, rx).await;
                    let r = r.map(|v| assert!(v.is_err(), "nothing was sent"));
                    record(started, r, "sender dropped");
                }
                MPSC_LAST_SENDER => {
                    let (tx, rx) = ringline::mpsc::channel::<u32>(1);
                    HELD.with(|h| *h.borrow_mut() = Some(Box::new(tx)));
                    let started = Instant::now();
                    let r = ringline::timeout(wait, rx.recv()).await;
                    let r = r.map(|v| assert!(v.is_none(), "nothing was sent"));
                    record(started, r, "sender dropped");
                }
                MPSC_RECEIVER => {
                    let (tx, rx) = ringline::mpsc::channel::<u32>(1);
                    tx.try_send(0).expect("an empty channel has room");
                    HELD.with(|h| *h.borrow_mut() = Some(Box::new(rx)));
                    let started = Instant::now();
                    // Full: parks until the receiver drains a slot or goes.
                    let r = ringline::timeout(wait, tx.send(1)).await;
                    let r = r.map(|v| assert!(v.is_err(), "the receiver is gone"));
                    record(started, r, "receiver dropped");
                }
                _ => unreachable!(),
            }
        }))
    }

    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async move {
            match ROLE.load(Ordering::SeqCst) {
                CLOSER => {
                    for victim in VICTIM_CONNS.with(|v| std::mem::take(&mut *v.borrow_mut())) {
                        victim.close();
                    }
                }
                _ => {
                    let _guard = CountDrop;
                    let _held = HELD.with(|h| h.borrow_mut().take());
                    VICTIM_CONNS.with(|v| v.borrow_mut().push(conn));
                    std::future::pending::<()>().await;
                }
            }
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        Handler
    }
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn config() -> ringline::Config {
    ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .recv_buffer(16, 1024)
        .max_connections(16)
        .send_pool(16, 16384)
        .build()
        .expect("valid config")
}

/// Run `scenario`: a victim connection takes what the standalone task set
/// up, another connection closes it, and the standalone task reports how
/// its wait ended.
fn run(scenario: u8) -> Option<String> {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    *OUTCOME.lock().unwrap() = None;
    VICTIMS_DROPPED.store(0, Ordering::SeqCst);
    SCENARIO.store(scenario, Ordering::SeqCst);
    ROLE.store(VICTIM, Ordering::SeqCst);

    let (runtime, handles) = RinglineBuilder::new(config())
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<Handler>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");

    let victim = std::net::TcpStream::connect(addr).expect("connect victim");
    // Let the victim's task take what it holds before it is closed.
    std::thread::sleep(Duration::from_millis(50));
    ROLE.store(CLOSER, Ordering::SeqCst);
    let closer = std::net::TcpStream::connect(addr).expect("connect closer");
    wait_until("the victim's task to be dropped", || {
        VICTIMS_DROPPED.load(Ordering::SeqCst) > 0
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    while OUTCOME.lock().unwrap().is_none() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }

    runtime.shutdown();
    for h in handles {
        h.join().expect("worker panicked").expect("worker failed");
    }
    drop((victim, closer));
    OUTCOME.lock().unwrap().take()
}

/// A oneshot sender dropped with its connection's task wakes the receiver,
/// which sees the channel closed.
#[test]
fn a_oneshot_sender_dropped_with_its_connection_wakes_the_receiver() {
    assert_eq!(run(ONESHOT_SENDER).as_deref(), Some("sender dropped"));
}

/// The last mpsc sender dropped with its connection's task wakes the
/// receiver, which sees the channel closed.
#[test]
fn the_last_mpsc_sender_dropped_with_its_connection_wakes_the_receiver() {
    assert_eq!(run(MPSC_LAST_SENDER).as_deref(), Some("sender dropped"));
}

/// An mpsc receiver dropped with its connection's task wakes a blocked
/// sender, which sees the channel closed.
#[test]
fn an_mpsc_receiver_dropped_with_its_connection_wakes_a_blocked_sender() {
    assert_eq!(run(MPSC_RECEIVER).as_deref(), Some("receiver dropped"));
}
