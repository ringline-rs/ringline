//! `ConfigBuilder::tcp_user_timeout` ends an accepted connection whose peer
//! does not read, and releases the guards of its queued sends; without it
//! the connection stays open.
//!
//! Each test accepts one connection, through the acceptor thread from the
//! listener the runtime creates for `bind` (the accepted socket takes the
//! option from the listener), whose task makes one guarded send larger than
//! the loopback socket buffers take, then waits for the send and for a read.
//! The peer never reads.
//!
//! On io_uring the send is zero-copy, so its guard stays alive while the
//! kernel holds the unsent bytes. On mio the guard is copied and dropped at
//! once, and only the end of the connection is checked. So it is on io_uring
//! when the zero-copy send met `RLIMIT_MEMLOCK` and was sent plain (#642):
//! from Linux 6.15 the send is charged to the user's locked memory, which
//! other test processes running at the same time share.
//!
//! Linux only: the option does not exist elsewhere.

#![cfg(target_os = "linux")]
#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::io;
use std::net::{SocketAddr, TcpStream};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use metriken::CounterGroupMetric;
use ringline::{
    AsyncEventHandler, ConfigBuilder, ConnCtx, GuardBox, ParseResult, RegionId, RinglineBuilder,
    SendGuard, SendPart,
};

/// The tests share the statics below, and `cargo test` runs them in one
/// process.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// What the connection's task saw.
#[derive(Debug, Clone)]
struct Seen {
    /// When the guarded send was queued.
    filled_at: Instant,
    /// When the read after the send resolved.
    ended_at: Instant,
    /// The guarded send's result.
    send: String,
    /// The read's result: the bytes it consumed, 0 at the end.
    read: usize,
}

static SEEN: Mutex<Option<Seen>> = Mutex::new(None);

/// Guards not yet dropped.
static LIVE: AtomicUsize = AtomicUsize::new(0);

/// Larger than the loopback socket buffers take while the peer does not
/// read, and small enough to fit under an 8 MiB `RLIMIT_MEMLOCK`.
const GUARD_LEN: usize = 4 << 20;

struct VecGuard(Vec<u8>);

impl VecGuard {
    fn new() -> Self {
        LIVE.fetch_add(1, Ordering::SeqCst);
        VecGuard(vec![7; GUARD_LEN])
    }
}

impl SendGuard for VecGuard {
    fn as_ptr_len(&self) -> (*const u8, u32) {
        (self.0.as_ptr(), self.0.len() as u32)
    }
    fn region(&self) -> RegionId {
        RegionId::UNREGISTERED
    }
}

impl Drop for VecGuard {
    fn drop(&mut self) {
        LIVE.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Whether the guarded send stayed zero-copy: on io_uring, none of this
/// process's zero-copy sends met `RLIMIT_MEMLOCK`.
fn stayed_zero_copy() -> bool {
    cfg!(has_io_uring)
        && ringline::metrics::POOL
            .counter_value(ringline::metrics::pool::SEND_ZC_ENOMEM)
            .unwrap_or(0)
            == 0
}

fn describe<T: std::fmt::Debug>(result: io::Result<T>) -> String {
    match result {
        Ok(v) => format!("Ok({v:?})"),
        Err(e) => format!("Err({:?})", e.kind()),
    }
}

/// Makes the guarded send, then waits for it and for a read, and records
/// what it saw.
struct Filler;

impl AsyncEventHandler for Filler {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async move {
            let guard = GuardBox::new(VecGuard::new());
            let filled_at = Instant::now();
            let (_, sent) = conn
                .send_parts()
                .submit_batch_await(vec![SendPart::Guard(guard)])
                .expect("guard send accepted");
            let send = describe(sent.await);
            let read = conn.with_data(|d| ParseResult::Consumed(d.len())).await;
            *SEEN.lock().unwrap() = Some(Seen {
                filled_at,
                ended_at: Instant::now(),
                send,
                read,
            });
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        Filler
    }
}

fn config(timeout: Option<Duration>) -> ConfigBuilder {
    let builder = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .max_connections(16)
        .send_pool(16, 16384)
        .blocking_threads(0)
        .resolver_threads(0)
        .spawner_threads(0);
    match timeout {
        Some(t) => builder.tcp_user_timeout(t),
        None => builder,
    }
}

const TIMEOUT: Duration = Duration::from_millis(1000);

/// How long after the send the connection may take to end: the timeout plus
/// the slack of the kernel's probe timer and of a loaded test host.
const WITHIN: Duration = Duration::from_secs(6);

fn wait_seen(limit: Duration) -> Option<Seen> {
    let deadline = Instant::now() + limit;
    loop {
        if let Some(seen) = SEEN.lock().unwrap().clone() {
            return Some(seen);
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn wait_guards_dropped(limit: Duration) -> bool {
    let deadline = Instant::now() + limit;
    while LIVE.load(Ordering::SeqCst) != 0 {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    true
}

/// The peer does not read; the connection ends within the bound and the
/// guard is dropped.
#[test]
fn an_accepted_connection_ends_at_the_timeout() {
    let _serial = serial();
    *SEEN.lock().unwrap() = None;
    LIVE.store(0, Ordering::SeqCst);
    let (runtime, handles) =
        RinglineBuilder::new(config(Some(TIMEOUT)).build().expect("valid config"))
            .bind("127.0.0.1:0".parse().unwrap())
            .launch::<Filler>()
            .expect("launch");
    let addr: SocketAddr = runtime.bound_addr().expect("bound address");
    let peer = TcpStream::connect(addr).expect("connect");

    let seen = wait_seen(WITHIN + Duration::from_secs(4))
        .unwrap_or_else(|| panic!("the connection did not end"));
    let took = seen.ended_at - seen.filled_at;
    eprintln!("ended after {took:?}: {seen:?}");
    assert!(
        took >= TIMEOUT && took <= WITHIN,
        "the connection ended after {took:?}"
    );
    assert_eq!(seen.read, 0, "the read sees the end");
    // A zero-copy send is still in progress when the connection ends. A
    // copied one (mio, or io_uring's plain fallback) completes first when
    // the socket buffers take all of it, and otherwise fails; which of the
    // two depends on the host's `tcp_wmem` and `tcp_rmem`. The error is the
    // socket's (`ETIMEDOUT`), or `EPIPE` when the connection's read took
    // that error first, which a copied send sees on either backend (measured
    // on io_uring: a plain `send`, and a guarded send after the fallback, got
    // `BrokenPipe`; a zero-copy send in progress got `TimedOut`).
    if stayed_zero_copy() {
        assert_eq!(seen.send, "Err(TimedOut)");
    } else {
        assert!(
            ["Err(TimedOut)", "Err(BrokenPipe)"].contains(&seen.send.as_str())
                || seen.send == format!("Ok({GUARD_LEN})"),
            "the send was {}",
            seen.send
        );
    }
    assert!(
        wait_guards_dropped(Duration::from_secs(5)),
        "the guard was not dropped"
    );
    drop(peer);
    runtime.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}

/// Without the option, the connection whose peer does not read is still
/// open, and on io_uring its guard still held, at three times the timeout
/// the other test uses. It ends once the peer closes.
#[test]
fn without_the_option_the_connection_stays_open() {
    let _serial = serial();
    *SEEN.lock().unwrap() = None;
    LIVE.store(0, Ordering::SeqCst);
    let (runtime, handles) = RinglineBuilder::new(config(None).build().expect("valid config"))
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<Filler>()
        .expect("launch");
    let addr: SocketAddr = runtime.bound_addr().expect("bound address");
    let peer = TcpStream::connect(addr).expect("connect");

    std::thread::sleep(3 * TIMEOUT);
    assert!(
        SEEN.lock().unwrap().is_none(),
        "the connection ended: {:?}",
        SEEN.lock().unwrap()
    );
    if stayed_zero_copy() {
        assert_eq!(LIVE.load(Ordering::SeqCst), 1, "the guard is held");
    }
    drop(peer);
    assert!(
        wait_seen(Duration::from_secs(10)).is_some(),
        "the connection did not end after the peer closed"
    );
    assert!(
        wait_guards_dropped(Duration::from_secs(5)),
        "the guard was not dropped"
    );
    runtime.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}
