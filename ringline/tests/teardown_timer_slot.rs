//! A connection's task dropped while it awaits a sleep gives the sleep's
//! timer slot back. The task is dropped when its connection closes, outside
//! any task poll, where the driver is not reachable; before the fix the slot
//! leaked there, and after `timer_slots` such closes every sleep found the
//! pool empty (`try_sleep` failed, `sleep` panicked).

#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::io::Read;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, ConnCtx, RinglineBuilder};

/// The tests share counters, so they run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

const TIMER_SLOTS: u32 = 8;
/// More connections than timer slots close while their task sleeps.
const SLEEPERS: usize = 3 * TIMER_SLOTS as usize;

static ACCEPTED: AtomicUsize = AtomicUsize::new(0);
static ARMED: AtomicUsize = AtomicUsize::new(0);
static EXHAUSTED: AtomicUsize = AtomicUsize::new(0);
static DROPPED: AtomicUsize = AtomicUsize::new(0);

/// Counts the connection tasks that have been dropped.
struct CountDrop;

impl Drop for CountDrop {
    fn drop(&mut self) {
        DROPPED.fetch_add(1, Ordering::SeqCst);
    }
}

/// The first `SLEEPERS` connections sleep far longer than the test runs, so
/// they are still sleeping when their connection closes. The next one is the
/// probe: it sleeps briefly with the infallible `sleep` (which panics on an
/// empty pool, closing the connection) and then replies.
struct SleepsInConnection;

impl AsyncEventHandler for SleepsInConnection {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async move {
            let n = ACCEPTED.fetch_add(1, Ordering::SeqCst);
            if n >= SLEEPERS {
                ringline::sleep(Duration::from_millis(10)).await;
                ringline::timeout(Duration::from_secs(5), std::future::ready(()))
                    .await
                    .expect("ready future does not time out");
                let _ = conn.send_nowait(b"ok");
                // Hold the connection until the client closes it.
                std::future::pending::<()>().await;
            }
            let _guard = CountDrop;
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

#[test]
fn sleeps_dropped_with_their_connections_free_their_timer_slots() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    ACCEPTED.store(0, Ordering::SeqCst);
    ARMED.store(0, Ordering::SeqCst);
    EXHAUSTED.store(0, Ordering::SeqCst);
    DROPPED.store(0, Ordering::SeqCst);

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
        let client = std::net::TcpStream::connect(addr).expect("connect");
        // Wait until the task has armed its sleep (or found the pool
        // empty), then reset and wait for the task to be dropped, so no more
        // than one sleeper holds a slot at a time.
        wait_until("the sleeper to arm", || {
            ARMED.load(Ordering::SeqCst) + EXHAUSTED.load(Ordering::SeqCst) > i
        });
        reset(client);
        wait_until("the sleeper's task to be dropped", || {
            DROPPED.load(Ordering::SeqCst) > i
        });
    }

    // A new connection's `sleep` and `timeout` still find a free slot.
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
