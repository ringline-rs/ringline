//! A `SleepFuture` is `Send`, so it can outlive the runtime that armed it and
//! be dropped or polled on another runtime's worker. Its timer slot belongs
//! to the pool that armed it: on another worker it neither frees that
//! worker's slot of the same index nor resolves when that slot's timer fires.
//!
//! A later runtime's worker can build its timer pool at the address an
//! earlier one's had, so these tests start several runtimes in a row.

#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::io::Read;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::time::Duration;

use ringline::{AsyncEventHandler, ConfigBuilder, ConnCtx, RinglineBuilder, SleepFuture};

/// The tests share `KEPT` and `ROLE`, so they run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

/// Sleeps armed by an earlier runtime, kept past its shutdown.
static KEPT: Mutex<Vec<SleepFuture>> = Mutex::new(Vec::new());

/// What the next accepted connection's task does.
static ROLE: AtomicU8 = AtomicU8::new(KEEP);
/// Arm a 60 s sleep, keep it in `KEPT`, reply "ok".
const KEEP: u8 = 0;
/// Arm a 200 ms sleep, drop every kept sleep, await the sleep, reply "ok".
const DROP_KEPT: u8 = 1;
/// Arm a 10 ms sleep, await one kept sleep under a 300 ms timeout, await
/// the 10 ms sleep, reply "ok" if the kept sleep timed out, "er" if it
/// resolved.
const POLL_KEPT: u8 = 2;

/// Connection tasks started, to tell a connection the runtime served from
/// one it never saw.
static STARTED: AtomicUsize = AtomicUsize::new(0);

struct Handler;

impl AsyncEventHandler for Handler {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        STARTED.fetch_add(1, Ordering::SeqCst);
        async move {
            match ROLE.load(Ordering::SeqCst) {
                KEEP => {
                    let sleep = ringline::try_sleep(Duration::from_secs(60)).expect("free slot");
                    KEPT.lock().unwrap().push(sleep);
                    let _ = conn.send_nowait(b"ok");
                }
                DROP_KEPT => {
                    let own = ringline::try_sleep(Duration::from_millis(200)).expect("free slot");
                    drop(std::mem::take(&mut *KEPT.lock().unwrap()));
                    own.await;
                    let _ = conn.send_nowait(b"ok");
                }
                _ => {
                    let own = ringline::try_sleep(Duration::from_millis(10)).expect("free slot");
                    let kept = KEPT.lock().unwrap().pop().expect("a kept sleep");
                    let resolved = ringline::timeout(Duration::from_millis(300), kept)
                        .await
                        .is_ok();
                    own.await;
                    let _ = conn.send_nowait(if resolved { b"er" } else { b"ok" });
                }
            }
            // Hold the connection until the test shuts the runtime down.
            std::future::pending::<()>().await;
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        Handler
    }
}

/// Start a one-worker runtime, run one connection in `role`, and return its
/// two-byte reply (`None` if none came in 10 s; the host the tests run on
/// can be loaded) after shutting down.
fn one_connection(role: u8) -> Option<[u8; 2]> {
    ROLE.store(role, Ordering::SeqCst);
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .recv_buffer(16, 1024)
        .max_connections(16)
        .send_pool(16, 16384)
        .timer_slots(8)
        .build()
        .expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<Handler>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");
    let mut result = None;
    for _ in 0..5 {
        let started = STARTED.load(Ordering::SeqCst);
        let mut client = std::net::TcpStream::connect(addr).expect("connect");
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .expect("set_read_timeout");
        let mut reply = [0u8; 2];
        result = client.read_exact(&mut reply).ok().map(|()| reply);
        // On this line an earlier runtime's acceptor thread can outlive its
        // shutdown and accept, then close, a connection on this runtime's
        // listener when the listener reuses its fd number. Such a
        // connection never reaches `on_accept`; connect again.
        if result.is_some() || STARTED.load(Ordering::SeqCst) != started {
            break;
        }
    }
    runtime.shutdown();
    for h in handles {
        h.join().expect("worker panicked").expect("worker failed");
    }
    result
}

/// Sleeps kept from earlier runtimes and dropped on a later runtime's worker
/// do not free the slot of that worker's own sleep, which still completes.
#[test]
fn sleeps_from_earlier_runtimes_do_not_free_a_later_runtimes_slot() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    KEPT.lock().unwrap().clear();
    for round in 0..10 {
        for _ in 0..8 {
            assert_eq!(one_connection(KEEP), Some(*b"ok"));
        }
        assert_eq!(
            one_connection(DROP_KEPT),
            Some(*b"ok"),
            "round {round}: the later runtime's sleep never completed"
        );
    }
}

/// A 60 s sleep kept from an earlier runtime and polled on a later
/// runtime's worker does not resolve when that worker's timer in the same
/// slot fires.
#[test]
fn a_sleep_from_an_earlier_runtime_polled_on_a_later_one_does_not_resolve() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    KEPT.lock().unwrap().clear();
    for round in 0..5 {
        assert_eq!(one_connection(KEEP), Some(*b"ok"));
        assert_eq!(
            one_connection(POLL_KEPT),
            Some(*b"ok"),
            "round {round}: a 60 s sleep polled on another runtime resolved early"
        );
    }
    KEPT.lock().unwrap().clear();
}
