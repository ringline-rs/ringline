//! A zero-copy `SendGuard` must remain alive after its `SendCompletion`
//! resolves until the kernel posts its notification (`IORING_CQE_F_NOTIF` /
//! `F_NOTIF`) when the peer drains and acknowledges the bytes. Meanwhile, a
//! follow-up send on the same connection must still complete without waiting
//! for that notification.

#![cfg(all(target_os = "linux", any(has_io_uring, uring_engine_only)))]
#![allow(clippy::manual_async_fn)]

mod common;

use std::future::Future;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use ringline::{
    AsyncEventHandler, ConfigBuilder, Connection, GuardBox, ParseResult, RegionId, RinglineBuilder,
    SendGuard,
};

/// Fits inside the loopback socket buffer so `SendCompletion` resolves before
/// the peer reads, while staying above `send_zc_threshold` (4096).
const GUARD_LEN: usize = 65536;
const TAIL: &[u8] = b":tail";

static GUARD_DROPPED: AtomicBool = AtomicBool::new(false);
static DROPPED_BEFORE_READ: AtomicBool = AtomicBool::new(false);
static SENDS_COMPLETED: AtomicBool = AtomicBool::new(false);

struct DropTrackGuard {
    data: Vec<u8>,
    dropped: Arc<AtomicBool>,
}

impl SendGuard for DropTrackGuard {
    fn as_bytes(&self) -> &[u8] {
        &self.data
    }
    fn region(&self) -> RegionId {
        RegionId::UNREGISTERED
    }
}

impl Drop for DropTrackGuard {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
        GUARD_DROPPED.store(true, Ordering::SeqCst);
    }
}

struct Handler;

impl AsyncEventHandler for Handler {
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            if conn.with_data(|d| ParseResult::Consumed(d.len())).await == 0 {
                return;
            }
            let dropped = Arc::new(AtomicBool::new(false));
            let payload: Vec<u8> = (0..GUARD_LEN).map(|i| (i % 251) as u8).collect();
            let guard = GuardBox::new(DropTrackGuard {
                data: payload,
                dropped: dropped.clone(),
            });
            let sent = conn
                .send_parts()
                .build(|b| b.guard(guard).submit())
                .expect("guard send accepted");
            let n = sent.await.expect("guard send completed");
            assert_eq!(n as usize, GUARD_LEN);

            // A follow-up send on the same connection completes even while the
            // first send's notification has not landed yet.
            let tail = conn.send(TAIL).expect("tail send accepted");
            assert_eq!(tail.await.expect("tail completed") as usize, TAIL.len());

            // Give the event loop a turn to process any premature release.
            ringline::sleep(Duration::from_millis(20)).await;
            DROPPED_BEFORE_READ.store(dropped.load(Ordering::SeqCst), Ordering::SeqCst);
            SENDS_COMPLETED.store(true, Ordering::SeqCst);

            // Keep the connection open until the peer reads and closes.
            while conn.with_data(|d| ParseResult::Consumed(d.len())).await > 0 {}
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        Handler
    }
}

#[test]
fn guard_is_released_only_after_notification_when_peer_reads() {
    GUARD_DROPPED.store(false, Ordering::SeqCst);
    DROPPED_BEFORE_READ.store(false, Ordering::SeqCst);
    SENDS_COMPLETED.store(false, Ordering::SeqCst);

    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .max_connections(16)
        .send_pool(16, 16384)
        .build()
        .expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<Handler>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");

    let enomem_before = ringline::metrics::POOL
        .value(ringline::metrics::pool::SEND_ZC_ENOMEM)
        .unwrap_or(0);

    let mut peer = TcpStream::connect(addr).expect("connect");
    peer.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    peer.write_all(b"x").unwrap();

    // Wait for both SendCompletions to resolve while the peer has not read.
    let deadline = Instant::now() + Duration::from_secs(5);
    while !SENDS_COMPLETED.load(Ordering::SeqCst) {
        assert!(
            Instant::now() < deadline,
            "sends did not complete while peer held back reads"
        );
        std::thread::sleep(Duration::from_millis(2));
    }

    let enomem_after = ringline::metrics::POOL
        .value(ringline::metrics::pool::SEND_ZC_ENOMEM)
        .unwrap_or(0);
    if enomem_after == enomem_before {
        assert!(
            !DROPPED_BEFORE_READ.load(Ordering::SeqCst),
            "SendGuard was dropped on send completion before F_NOTIF / peer read"
        );
    }

    // Drain the payload + tail so the kernel frees the skb and posts F_NOTIF.
    let mut got = vec![0u8; GUARD_LEN + TAIL.len()];
    peer.read_exact(&mut got).expect("read payload and tail");
    for (i, &b) in got[..GUARD_LEN].iter().enumerate() {
        assert_eq!(b, (i % 251) as u8, "payload byte {i}");
    }
    assert_eq!(&got[GUARD_LEN..], TAIL);

    let drop_deadline = Instant::now() + Duration::from_secs(5);
    while !GUARD_DROPPED.load(Ordering::SeqCst) {
        assert!(
            Instant::now() < drop_deadline,
            "SendGuard was not dropped after peer read the payload"
        );
        std::thread::sleep(Duration::from_millis(2));
    }

    drop(peer);
    runtime.shutdown();
    common::join_workers(&runtime, handles);
}
