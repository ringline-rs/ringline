//! With `zero_copy_copied_fallback(false)`, a connection whose zero-copy
//! sends the kernel copied keeps sending its guards zero-copy: on loopback
//! the kernel copies a zero-copy send's data and says so in the notification
//! (`IORING_NOTIF_USAGE_ZC_COPIED`), and the report is counted but does not
//! switch the connection to copies (#842). `zc_copied_fallback.rs` is the
//! same test with the fallback on.
//!
//! The path a send took is read from its guard: a zero-copy send holds the
//! guard until the notification arrives, and a gathered copy drops it before
//! `submit` returns.
//!
//! One test: the counter it reads is process-wide.

#![cfg(all(target_os = "linux", any(has_io_uring, uring_engine_only)))]
#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use metriken::CounterGroupMetric;
use ringline::{
    AsyncEventHandler, ConfigBuilder, Connection, GuardBox, ParseResult, RegionId, RinglineBuilder,
    SendGuard,
};

/// Guarded bytes per send: at or above the default `send_zc_threshold`
/// (4096), so a send goes out zero-copy unless the fallback applies, and
/// within one send-pool slot, so the fallback can gather it.
const LEN: usize = 8192;
/// Sends after the copied report; each must still go out zero-copy.
const LATER: usize = 3;
/// How long the handler waits for the first notification's report.
const REPORT_WAIT: Duration = Duration::from_secs(10);

fn pattern(send: usize, i: usize) -> u8 {
    (i.wrapping_mul(7).wrapping_add(13 + send) % 251) as u8
}

/// Owns its bytes and records when it is dropped.
struct FlagGuard {
    bytes: Vec<u8>,
    dropped: Arc<AtomicBool>,
}

impl SendGuard for FlagGuard {
    fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
    fn region(&self) -> RegionId {
        RegionId::UNREGISTERED
    }
}

impl Drop for FlagGuard {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::Release);
    }
}

fn send_zc_copied() -> u64 {
    ringline::metrics::POOL
        .counter_value(ringline::metrics::pool::SEND_ZC_COPIED)
        .unwrap_or(0)
}

/// What the handler saw, for the test thread to check.
#[derive(Debug, Default)]
struct Outcome {
    /// Whether each send's guard had been dropped when `submit` returned.
    dropped_at_submit: Vec<bool>,
    /// The first send's completion result.
    first_result: Option<Result<u32, String>>,
    /// Milliseconds until the copied report was counted, if it was.
    report_after_ms: Option<u128>,
}

static OUTCOME: Mutex<Option<Outcome>> = Mutex::new(None);

/// Submits a guarded send of `LEN` bytes for send number `n`, and returns
/// its completion and whether the guard was dropped by the time `submit`
/// returned.
fn send(conn: &mut Connection, n: usize) -> (ringline::SendCompletion, bool) {
    let dropped = Arc::new(AtomicBool::new(false));
    let guard = GuardBox::new(FlagGuard {
        bytes: (0..LEN).map(|i| pattern(n, i)).collect(),
        dropped: dropped.clone(),
    });
    let completion = conn
        .send_parts()
        .build(|b| b.guard(guard).submit())
        .expect("guard send accepted");
    (completion, dropped.load(Ordering::Acquire))
}

struct Sender;

impl AsyncEventHandler for Sender {
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            if conn
                .with_data(|data| ParseResult::Consumed(data.len()))
                .await
                == 0
            {
                return;
            }
            let mut out = Outcome::default();
            let before = send_zc_copied();
            let (first, dropped) = send(&mut conn, 0);
            out.dropped_at_submit.push(dropped);
            out.first_result = Some(first.await.map_err(|e| e.to_string()));
            let start = Instant::now();
            while start.elapsed() < REPORT_WAIT {
                if send_zc_copied() > before {
                    out.report_after_ms = Some(start.elapsed().as_millis());
                    break;
                }
                ringline::sleep(Duration::from_millis(1)).await;
            }
            for n in 1..=LATER {
                let (completion, dropped) = send(&mut conn, n);
                out.dropped_at_submit.push(dropped);
                drop(completion);
            }
            *OUTCOME.lock().unwrap() = Some(out);
            while conn
                .with_data(|data| ParseResult::Consumed(data.len()))
                .await
                > 0
            {}
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        Sender
    }
}

#[test]
fn without_the_fallback_a_copied_connection_keeps_sending_zero_copy() {
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .max_connections(16)
        .send_pool(16, 16384)
        .zero_copy_copied_fallback(false)
        .build()
        .expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<Sender>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");
    let before = send_zc_copied();

    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    stream.write_all(b"x").unwrap();
    let mut got = vec![0u8; LEN];
    for n in 0..=LATER {
        stream
            .read_exact(&mut got)
            .unwrap_or_else(|e| panic!("send {n}: not delivered in full: {e}"));
        if let Some(i) = (0..LEN).find(|&i| got[i] != pattern(n, i)) {
            panic!("send {n}: differs at byte {i}");
        }
    }

    let out = OUTCOME
        .lock()
        .unwrap()
        .take()
        .expect("the handler finished");
    assert_eq!(
        out.first_result,
        Some(Ok(LEN as u32)),
        "first send: {out:?}"
    );
    assert!(
        !out.dropped_at_submit[0],
        "the first send, at the threshold, must go out zero-copy and hold its guard: {out:?}"
    );
    assert!(
        out.report_after_ms.is_some(),
        "no IORING_NOTIF_USAGE_ZC_COPIED report on loopback within {REPORT_WAIT:?}: {out:?}"
    );
    assert!(
        out.dropped_at_submit[1..].iter().all(|&d| !d),
        "with the fallback off, every send after the report must still go out zero-copy \
         and hold its guard past submit: {out:?}"
    );
    assert_eq!(
        send_zc_copied() - before,
        1,
        "the report is still counted, once per connection: {out:?}"
    );

    drop(stream);
    runtime.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}
