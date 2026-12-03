#![allow(clippy::manual_async_fn)]
//! A `Drop` that calls `send`, `shutdown_write`, `eof_truncated` or the
//! connection's accessors must not panic when the worker drops its tasks at exit (F24,
//! D14 of `docs/journal/2026-11-send-recv-paradigms-audit.md`). Those calls
//! need the worker's driver, which does not exist at that point; `send`
//! returns `NotConnected`, `shutdown_write` does nothing, and the others
//! return `false` or `None`.
//!
//! Its own test binary: the handler reports through the statics below.

mod common;

use std::future::Future;
use std::io;
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, Connection, RinglineBuilder};

static ACCEPTED: AtomicBool = AtomicBool::new(false);
static DROPPED: AtomicBool = AtomicBool::new(false);
/// 0 unset, 1 `NotConnected`, 2 other error, 3 `Ok`.
static SEND: AtomicU8 = AtomicU8::new(0);
static SEND_PARTS: AtomicU8 = AtomicU8::new(0);
static SHUTDOWN_RETURNED: AtomicBool = AtomicBool::new(false);
/// 0 unset, 1 false, 2 true.
static EOF_TRUNCATED: AtomicU8 = AtomicU8::new(0);
/// Set once `peer_addr`, `listener`, `is_outbound` and `try_with_data`
/// returned `None`, `None`, `false` and `None`.
static ACCESSORS_EMPTY: AtomicBool = AtomicBool::new(false);
/// Set once `tls_info` and `send_pool_held` returned `None` and 0, and
/// `forward_recv_buf` and `send_parts().submit_batch` returned `NotConnected`.
static OTHERS: AtomicBool = AtomicBool::new(false);

fn classify<T>(r: io::Result<T>) -> u8 {
    match r {
        Ok(_) => 3,
        Err(e) if e.kind() == io::ErrorKind::NotConnected => 1,
        Err(_) => 2,
    }
}

/// Owns the connection and uses it from `Drop`.
struct UsesConnOnDrop(Connection);

impl Drop for UsesConnOnDrop {
    fn drop(&mut self) {
        SEND.store(classify(self.0.send(b"x")), Ordering::SeqCst);
        SEND_PARTS.store(
            classify(self.0.send_parts().build(|b| b.copy(b"x").submit())),
            Ordering::SeqCst,
        );
        self.0.shutdown_write();
        SHUTDOWN_RETURNED.store(true, Ordering::SeqCst);
        let t = self.0.eof_truncated();
        EOF_TRUNCATED.store(if t { 2 } else { 1 }, Ordering::SeqCst);
        let empty = self.0.peer_addr().is_none()
            && self.0.listener().is_none()
            && !self.0.is_outbound()
            && self
                .0
                .try_with_data(|_| ringline::ParseResult::Consumed(0))
                .is_none();
        ACCESSORS_EMPTY.store(empty, Ordering::SeqCst);
        OTHERS.store(
            self.0.tls_info().is_none()
                && self.0.send_pool_held() == 0
                && classify(self.0.forward_recv_buf(b"x")) == 1
                && classify(
                    self.0
                        .send_parts()
                        .submit_batch(vec![ringline::SendPart::Copy(b"x")]),
                ) == 1,
            Ordering::SeqCst,
        );
        DROPPED.store(true, Ordering::SeqCst);
    }
}

struct Handler;

impl AsyncEventHandler for Handler {
    fn on_accept(&self, conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            let _guard = UsesConnOnDrop(conn);
            ACCEPTED.store(true, Ordering::SeqCst);
            // Parked until shutdown drops the task.
            ringline::sleep(Duration::from_secs(600)).await;
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        Handler
    }
}

#[test]
fn connection_calls_in_a_drop_at_worker_exit_do_not_panic() {
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .max_connections(16)
        .send_pool(16, 16384)
        .blocking_threads(0)
        .resolver_threads(0)
        .spawner_threads(0)
        .task_panic_policy(ringline::TaskPanicPolicy::Shutdown)
        .build()
        .expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<Handler>()
        .expect("launch");
    let _peer = TcpStream::connect(runtime.bound_addr().unwrap()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !ACCEPTED.load(Ordering::SeqCst) {
        assert!(Instant::now() < deadline, "connection never accepted");
        std::thread::sleep(Duration::from_millis(5));
    }
    runtime.shutdown();
    // Under `TaskPanicPolicy::Shutdown` a panic in the drop makes the join
    // fail; `DROPPED` below catches it under any policy.
    common::join_workers(&runtime, handles);

    assert!(DROPPED.load(Ordering::SeqCst), "the Drop did not finish");
    assert_eq!(SEND.load(Ordering::SeqCst), 1, "send: NotConnected");
    assert_eq!(
        SEND_PARTS.load(Ordering::SeqCst),
        1,
        "send_parts().build: NotConnected"
    );
    assert!(SHUTDOWN_RETURNED.load(Ordering::SeqCst));
    assert_eq!(EOF_TRUNCATED.load(Ordering::SeqCst), 1, "eof_truncated");
    assert!(
        ACCESSORS_EMPTY.load(Ordering::SeqCst),
        "peer_addr, listener, is_outbound, try_with_data"
    );
    assert!(
        OTHERS.load(Ordering::SeqCst),
        "tls_info, send_pool_held, forward_recv_buf, submit_batch"
    );
}
