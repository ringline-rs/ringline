//! Per-connection send order with a bounded send waiting
//! (`docs/send-pool-partition-design.md`, section 2). A connection whose
//! peer has stopped reading holds more than the socket buffers take, four
//! bounded sends queued behind it, and a bounded send waiting for send-pool
//! capacity. A plain send made then is refused, and the peer reads the
//! waiting send's bytes before those of a plain send made once it has been
//! admitted. A close fails the waiting send.

#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, Connection, ParseResult, RinglineBuilder};

mod common;

const SLOT: usize = 32768;
const SLOTS: u16 = 8;

/// One fill guard's length. A zero-copy send is charged whole to
/// `RLIMIT_MEMLOCK` until its notification, so this stays under an 8 MiB
/// limit (a later guard that finds the limit taken by earlier ones goes out
/// as a plain send, which stalls all the same); [`fill`] queues
/// guards until they add up to more than the kernel takes while the peer
/// reads nothing ([`common::stalled_send_len`]).
#[cfg(any(has_io_uring, uring_engine_only))]
const GUARD_LEN: usize = 4 << 20;

/// The bytes of the fill, of the bounded sends and of the sends made after.
const FILL: u8 = 1;
const QUEUED: u8 = 3;
const WAITING: u8 = 4;
const PLAIN: u8 = 9;
const TAIL: &[u8] = b"tail";

#[cfg(any(has_io_uring, uring_engine_only))]
struct VecGuard(Vec<u8>);

#[cfg(any(has_io_uring, uring_engine_only))]
impl ringline::SendGuard for VecGuard {
    fn as_bytes(&self) -> &[u8] {
        &self.0
    }
    fn region(&self) -> ringline::RegionId {
        ringline::RegionId::UNREGISTERED
    }
}

/// On io_uring (including `ringline_uring_backend`): zero-copy sends the peer
/// will not take in full.
#[cfg(any(has_io_uring, uring_engine_only))]
fn fill(conn: &mut Connection) {
    for _ in 0..common::stalled_send_len().div_ceil(GUARD_LEN) {
        let guard = ringline::GuardBox::new(VecGuard(vec![FILL; GUARD_LEN]));
        conn.send_parts()
            .build(|b| b.guard(guard).submit())
            .expect("guard send accepted");
    }
}

/// On `MioBackend`: plain sends of at least 16 MiB, and more than the kernel
/// takes while the peer reads nothing ([`common::stalled_send_len`]), which
/// take no send-pool slot. macOS grows loopback socket buffers to 4 MiB a
/// side.
#[cfg(not(any(has_io_uring, uring_engine_only)))]
fn fill(conn: &mut Connection) {
    for _ in 0..common::stalled_send_len().max(16 << 20).div_ceil(1 << 16) {
        conn.send(&[FILL; 1 << 16]).expect("queued");
    }
}

/// What the sending task saw.
#[derive(Debug)]
struct Seen {
    /// Whether the waiting send was still waiting 50 ms after its first poll:
    /// the fill and the queued sends behind it stalled, so no queued send had
    /// returned its slots. The fill alone need not stall: on a host with
    /// small socket buffers the queued sends' 128 KiB keeps the queue full.
    stalled: bool,
    /// The refusal of the plain send made while the bounded send waited.
    refused: String,
    /// `tickets_waited` after the bounded send's first poll.
    tickets_waited: u64,
}

static SEEN: Mutex<Option<Seen>> = Mutex::new(None);

/// `metrics::send_admission` `[admitted, waited, wait_ns, waited_slots]`
/// gained between the fill and the waiting send's admission.
static ADMISSION: Mutex<Option<[u64; 4]>> = Mutex::new(None);

fn admission_counts() -> [u64; 4] {
    use ringline::metrics::{SEND_ADMISSION, send_admission as m};
    [m::ADMITTED, m::WAITED, m::WAIT_NS, m::WAITED_SLOTS]
        .map(|idx| SEND_ADMISSION.value(idx).unwrap_or(0))
}

/// The result of the bounded send that waited when its connection was
/// closed.
static CLOSED: Mutex<Option<String>> = Mutex::new(None);

/// The tests share the statics above, and `cargo test` runs them in one
/// process.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn kind(result: io::Result<impl Sized>) -> String {
    match result {
        Ok(_) => "Ok".to_string(),
        Err(e) => format!("{:?}: {e}", e.kind()),
    }
}

struct Sender;

impl AsyncEventHandler for Sender {
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            // The client's first byte picks the test: `g` sends after the
            // waiting send, `c` closes while it waits. `wait_for_server`'s
            // probe closes without one.
            let mut first_byte = 0;
            let n = conn
                .with_data(|d| {
                    first_byte = d.first().copied().unwrap_or(0);
                    ParseResult::Consumed(d.len())
                })
                .await;
            if n == 0 {
                return;
            }
            static QUEUED_BYTES: [u8; SLOT] = [QUEUED; SLOT];
            static WAITING_BYTES: [u8; 6 * SLOT] = [WAITING; 6 * SLOT];
            let before = admission_counts();
            fill(&mut conn);
            let mut queued = Vec::new();
            for _ in 0..4 {
                queued.push(conn.send_admitted(&QUEUED_BYTES).await.expect("admitted"));
            }
            let mut waiting = std::pin::pin!(conn.send_admitted(&WAITING_BYTES));
            let first =
                std::future::poll_fn(|cx| std::task::Poll::Ready(waiting.as_mut().poll(cx))).await;
            assert!(first.is_pending(), "the send waits for capacity");
            // The tests' premise: the fill and the queued sends stall with
            // bytes left in ringline, so the queued sends keep their slots
            // while the peer reads nothing.
            ringline::sleep(Duration::from_millis(50)).await;
            let stalled = std::future::poll_fn(|cx| {
                std::task::Poll::Ready(waiting.as_mut().poll(cx).is_pending())
            })
            .await;
            if !stalled {
                const NOT_STALLED: &str = "the sends did not stall";
                if first_byte == b'c' {
                    *CLOSED.lock().unwrap() = Some(NOT_STALLED.to_string());
                } else {
                    *SEEN.lock().unwrap() = Some(Seen {
                        stalled,
                        refused: NOT_STALLED.to_string(),
                        tickets_waited: 0,
                    });
                }
                return;
            }
            if first_byte == b'c' {
                conn.close();
                *CLOSED.lock().unwrap() = Some(kind(waiting.await));
                return;
            }
            let tickets_waited = ringline::send_admission_counters().tickets_waited;
            let refused = kind(conn.send(&[PLAIN; 100]));
            *SEEN.lock().unwrap() = Some(Seen {
                stalled,
                refused,
                tickets_waited,
            });
            let admitted = waiting.await.expect("admitted once the peer reads");
            let after = admission_counts();
            *ADMISSION.lock().unwrap() = Some(std::array::from_fn(|i| after[i] - before[i]));
            // The waiting send can be admitted when only two queued sends have
            // returned their slots, which leaves none free for a plain send.
            // Once all four have completed, two slots are free. The plain send
            // is made before `admitted` is awaited, so that the waiting send's
            // bytes can still be queued ahead of it.
            for send in queued {
                send.await.expect("sent");
            }
            conn.send(TAIL).expect("nothing waits now");
            admitted.await.expect("sent");
            conn.close();
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        Sender
    }
}

fn launch() -> (
    ringline::Runtime,
    Vec<std::thread::JoinHandle<Result<(), ringline::Error>>>,
) {
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .max_connections(16)
        .send_pool(SLOTS, SLOT as u32)
        .build()
        .expect("valid config");
    let launched = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<Sender>()
        .expect("launch");
    wait_for_server(launched.0.bound_addr().expect("bound"));
    launched
}

fn wait_for_server(addr: std::net::SocketAddr) {
    for _ in 0..200 {
        if TcpStream::connect(addr).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("server did not start on {addr}");
}

/// A plain send made while a bounded send waits on its connection is refused
/// with `Other`, and once the waiting send is admitted, a plain send goes out
/// after it: the peer reads the fill, the queued sends, the waiting send and
/// then the plain send, and never the refused one.
#[test]
fn a_plain_send_waits_its_turn_behind_a_waiting_bounded_send() {
    let _serial = serial();
    let (runtime, handles) = launch();
    let addr = runtime.bound_addr().expect("bound");

    let mut peer = TcpStream::connect(addr).expect("connect");
    peer.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    peer.write_all(b"g").unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let seen = loop {
        if let Some(seen) = SEEN.lock().unwrap().take() {
            break seen;
        }
        assert!(Instant::now() < deadline, "the sending task never waited");
        std::thread::sleep(Duration::from_millis(1));
    };
    assert!(
        seen.stalled,
        "the sends did not stall: the queued sends returned their slots \
         before the peer read"
    );
    assert_eq!(
        seen.refused, "Other: a send waits on this connection",
        "the plain send made while the bounded send waited"
    );
    assert_eq!(seen.tickets_waited, 1);

    let mut body = Vec::new();
    peer.read_to_end(&mut body).expect("read to the close");
    assert!(
        !body.contains(&PLAIN),
        "the refused send's bytes reached the peer"
    );
    assert!(body.ends_with(TAIL), "the plain send came last");
    let rest = &body[..body.len() - TAIL.len()];
    let waiting = &rest[rest.len() - 6 * SLOT..];
    assert!(
        waiting.iter().all(|&b| b == WAITING),
        "the waiting send's bytes come just before the plain send"
    );
    let rest = &rest[..rest.len() - 6 * SLOT];
    let queued = &rest[rest.len() - 4 * SLOT..];
    assert!(queued.iter().all(|&b| b == QUEUED));
    assert!(rest[..rest.len() - 4 * SLOT].iter().all(|&b| b == FILL));

    // Five bounded sends were admitted; only the last waited, for its six
    // slots, until the peer read.
    let [admitted, waited, wait_ns, waited_slots] =
        ADMISSION.lock().unwrap().take().expect("recorded");
    assert_eq!((admitted, waited, waited_slots), (5, 1, 6));
    assert!(wait_ns > 0, "the wait was timed");

    runtime.shutdown();
    common::join_workers(&runtime, handles);
}

/// A close fails a bounded send waiting on the connection with
/// `NotConnected` at once, and the peer reads the sends queued before it.
#[test]
fn close_fails_a_bounded_send_waiting_on_the_connection() {
    let _serial = serial();
    *CLOSED.lock().unwrap() = None;
    let (runtime, handles) = launch();
    let addr = runtime.bound_addr().expect("bound");
    let mut peer = TcpStream::connect(addr).expect("connect");
    peer.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    peer.write_all(b"c").unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let closed = loop {
        if let Some(closed) = CLOSED.lock().unwrap().take() {
            break closed;
        }
        assert!(Instant::now() < deadline, "the waiting send never resolved");
        std::thread::sleep(Duration::from_millis(1));
    };
    assert_eq!(closed, "NotConnected: connection is closing");
    let mut body = Vec::new();
    peer.read_to_end(&mut body).expect("read to the close");
    assert!(!body.contains(&WAITING), "the failed send's bytes went out");
    assert!(body.ends_with(&[QUEUED; 4 * SLOT]));

    runtime.shutdown();
    common::join_workers(&runtime, handles);
}
