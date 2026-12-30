//! A connection's task dropped while it awaits a sleep gives the sleep's
//! timer slot back. The task is dropped when its connection closes, outside
//! any task poll, where the driver is not reachable; the slot is queued
//! there and the event loop releases it, so after more than `timer_slots`
//! such closes a new sleep still finds a free slot.

#![allow(clippy::manual_async_fn)]

use std::cell::RefCell;
use std::future::Future;
use std::io::Read;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, ConnCtx, RinglineBuilder};

/// The tests share counters, so they run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

const TIMER_SLOTS: u32 = 8;
/// More connections than timer slots close while their task sleeps.
const SLEEPERS: usize = 3 * TIMER_SLOTS as usize;

static ARMED: AtomicUsize = AtomicUsize::new(0);
static EXHAUSTED: AtomicUsize = AtomicUsize::new(0);
static DROPPED: AtomicUsize = AtomicUsize::new(0);

/// What the next accepted connection's task does; set by the test before it
/// connects.
static ROLE: AtomicU8 = AtomicU8::new(SLEEPER);
const SLEEPER: u8 = 0;
const CLOSER: u8 = 1;
const PROBE: u8 = 2;

thread_local! {
    /// The sleeping connections on this worker, for a closer to close.
    static SLEEPING: RefCell<Vec<ConnCtx>> = const { RefCell::new(Vec::new()) };
}

/// Counts the connection tasks that have been dropped.
struct CountDrop;

impl Drop for CountDrop {
    fn drop(&mut self) {
        DROPPED.fetch_add(1, Ordering::SeqCst);
    }
}

/// A sleeper's task sleeps far longer than the test runs, so it is still
/// sleeping when its connection closes. A closer's task closes every sleeping
/// connection on its worker (as a proxy closes a client whose upstream
/// failed) and returns. The probe sleeps briefly with the infallible `sleep`
/// and `timeout` (which panic on an empty pool, closing the connection) and
/// then replies.
struct SleepsInConnection;

impl AsyncEventHandler for SleepsInConnection {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async move {
            match ROLE.load(Ordering::SeqCst) {
                PROBE => {
                    ringline::sleep(Duration::from_millis(10)).await;
                    ringline::timeout(Duration::from_secs(5), std::future::ready(()))
                        .await
                        .expect("ready future does not time out");
                    let _ = conn.send_nowait(b"ok");
                    // Hold the connection until the test shuts down.
                    std::future::pending::<()>().await;
                }
                CLOSER => {
                    for sleeper in SLEEPING.with(|s| std::mem::take(&mut *s.borrow_mut())) {
                        sleeper.close();
                    }
                }
                _ => {
                    let _guard = CountDrop;
                    SLEEPING.with(|s| s.borrow_mut().push(conn));
                    match ringline::try_sleep(Duration::from_secs(60)) {
                        Ok(sleep) => {
                            ARMED.fetch_add(1, Ordering::SeqCst);
                            sleep.await;
                        }
                        Err(_) => {
                            EXHAUSTED.fetch_add(1, Ordering::SeqCst);
                            std::future::pending::<()>().await;
                        }
                    }
                }
            }
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        SleepsInConnection
    }
}

/// Close `client` with a reset: `SO_LINGER` with a zero timeout turns the
/// close into an RST, which closes the connection on the server (a FIN alone
/// only ends the read half and leaves the sleeping task in place).
fn reset(client: std::net::TcpStream) {
    use std::os::fd::AsRawFd;
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    let rc = unsafe {
        libc::setsockopt(
            client.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            &linger as *const libc::linger as *const libc::c_void,
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0, "setsockopt(SO_LINGER) failed");
    drop(client);
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// How a sleeping connection is closed.
#[derive(Clone, Copy)]
enum Close {
    /// The peer resets the connection.
    #[cfg_attr(not(has_io_uring), allow(dead_code))]
    PeerReset,
    /// Another connection's task calls `ConnCtx::close` on it.
    ByAnotherTask,
}

/// `SLEEPERS` connections (more than `TIMER_SLOTS`) each arm a sleep and are
/// closed while it is pending; then a new connection's `sleep` and `timeout`
/// still find a free slot.
fn run(close: Close) {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    ARMED.store(0, Ordering::SeqCst);
    EXHAUSTED.store(0, Ordering::SeqCst);
    DROPPED.store(0, Ordering::SeqCst);
    ROLE.store(SLEEPER, Ordering::SeqCst);

    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .recv_buffer(16, 1024)
        .max_connections(16)
        .send_pool(16, 16384)
        .timer_slots(TIMER_SLOTS)
        .build()
        .expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<SleepsInConnection>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");

    for i in 0..SLEEPERS {
        ROLE.store(SLEEPER, Ordering::SeqCst);
        let client = std::net::TcpStream::connect(addr).expect("connect");
        // Wait until the task has armed its sleep (or found the pool
        // empty), then close the connection and wait for the task to be
        // dropped, so no more than one sleeper holds a slot at a time.
        wait_until("the sleeper to arm", || {
            ARMED.load(Ordering::SeqCst) + EXHAUSTED.load(Ordering::SeqCst) > i
        });
        // Kept open until the sleeper's task is gone.
        let _open = match close {
            Close::PeerReset => {
                reset(client);
                None
            }
            Close::ByAnotherTask => {
                ROLE.store(CLOSER, Ordering::SeqCst);
                let closer = std::net::TcpStream::connect(addr).expect("connect closer");
                Some((client, closer))
            }
        };
        wait_until("the sleeper's task to be dropped", || {
            DROPPED.load(Ordering::SeqCst) > i
        });
    }

    // A new connection's `sleep` and `timeout` still find a free slot.
    ROLE.store(PROBE, Ordering::SeqCst);
    let mut probe = std::net::TcpStream::connect(addr).expect("connect probe");
    probe
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("set_read_timeout");
    let mut reply = [0u8; 2];
    let probe_result = probe.read_exact(&mut reply);

    runtime.shutdown();
    for h in handles {
        h.join().expect("worker panicked").expect("worker failed");
    }

    assert_eq!(
        (
            ARMED.load(Ordering::SeqCst),
            EXHAUSTED.load(Ordering::SeqCst)
        ),
        (SLEEPERS, 0),
        "(armed, exhausted): closed connections' sleeps kept their timer slots"
    );
    probe_result.expect("the probe connection's sleep did not complete");
    assert_eq!(&reply, b"ok");
}

/// The reported case: clients that hang up while their task waits. io_uring
/// only: on this line's mio backend a reset seen by a read only ends the
/// read half, and a task that is not reading keeps running (and keeps its
/// sleep) until it returns, so the connection is not torn down under it.
#[cfg(has_io_uring)]
#[test]
fn sleeps_dropped_when_peers_reset_free_their_timer_slots() {
    run(Close::PeerReset);
}

/// Both backends: the connection is closed by another task while its own
/// task sleeps, and the task is dropped at teardown.
#[test]
fn sleeps_dropped_when_closed_by_another_task_free_their_timer_slots() {
    run(Close::ByAnotherTask);
}
