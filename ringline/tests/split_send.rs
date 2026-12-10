#![allow(clippy::manual_async_fn)]
//! A bounded send whose cost is a large share of the send pool is admitted in
//! pieces (RINGLINE-72): its bytes arrive in order and whole, no other send on
//! the connection lands between two pieces, a send larger than the pool is
//! sent, and dropping the send between pieces returns every slot and shuts
//! the write half, after which every send fails with a `BrokenPipe` that
//! names the bytes queued.
//!
//! The pool is 64 slots of 4096 bytes. A plaintext send of more than 32
//! slots (128 KiB) is split, into pieces of 64 / 16 = 4 slots (16 KiB).

mod common;

use std::future::Future;
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::pin::pin;
use std::sync::Mutex;
use std::task::Poll;
use std::time::{Duration, Instant};

use ringline::{
    AsyncEventHandler, ConfigBuilder, Connection, GuardBox, ParseResult, RegionId, RinglineBuilder,
    SendGuard, SendPart,
};

const SLOT: u32 = 4096;
const SLOTS: u16 = 64;
/// The bytes of one piece: 64 / 16 slots.
const PIECE: usize = 4 * SLOT as usize;
/// Split (50 slots, more than 32) and within the pool.
const SPLIT_LEN: usize = 200 * 1024;
/// More than the whole pool (512 slots).
const LARGE_LEN: usize = 2 * 1024 * 1024;

/// Byte `i` of a message: a pattern whose period (251) is prime to the piece
/// and slot sizes, so a piece out of place or repeated shows.
fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// Poll `fut` once, in the calling task, and report whether it is pending.
async fn poll_once<F: Future + Unpin>(fut: &mut F) -> bool {
    std::future::poll_fn(|cx| Poll::Ready(std::pin::Pin::new(&mut *fut).poll(cx).is_pending()))
        .await
}

/// Wait for the client's go byte; false for `wait_for_server`'s probe.
async fn go(conn: &mut Connection) -> bool {
    conn.with_data(|d| ParseResult::Consumed(d.len())).await != 0
}

fn config() -> ringline::Config {
    ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(256)
        .max_connections(16)
        .send_pool(SLOTS, SLOT)
        .build()
        .expect("valid config")
}

fn wait_for_server(addr: &str) {
    for _ in 0..200 {
        if TcpStream::connect(addr).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("server did not start on {addr}");
}

/// Launch `H`, send the go byte, read to EOF and return what arrived.
fn run<H: AsyncEventHandler>(read_delay: Duration) -> Vec<u8> {
    let (shutdown, handles) = RinglineBuilder::new(config())
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<H>()
        .expect("launch failed");
    let addr = shutdown.bound_addr().expect("bound_addr").to_string();
    wait_for_server(&addr);
    let mut stream = TcpStream::connect(&addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    stream.write_all(b"g").unwrap();
    std::thread::sleep(read_delay);
    let mut got = Vec::new();
    stream.read_to_end(&mut got).expect("read to EOF");
    shutdown.shutdown();
    common::join_workers(&shutdown, handles);
    got
}

// ── In order and complete ───────────────────────────────────────────────

/// The process-wide `ringline/send_admission` `admitted` counter.
fn admitted() -> u64 {
    use ringline::metrics::{SEND_ADMISSION, send_admission as m};
    SEND_ADMISSION.value(m::ADMITTED).unwrap_or(0)
}

/// The result and the pieces admitted (the `admitted` counter's rise).
static IN_ORDER: Mutex<Option<(std::io::Result<u32>, u64)>> = Mutex::new(None);

struct InOrder;

impl AsyncEventHandler for InOrder {
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            if !go(&mut conn).await {
                return;
            }
            let data = pattern(SPLIT_LEN);
            let before = admitted();
            let result = conn.send_backpressured(&data).await;
            let admitted = admitted() - before;
            *IN_ORDER.lock().unwrap() = Some((result, admitted));
            let _ = conn.send_backpressured(b"END").await;
            conn.close();
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        InOrder
    }
}

#[test]
fn a_split_send_arrives_in_order_and_completes() {
    let got = run::<InOrder>(Duration::ZERO);
    let (result, admitted) = IN_ORDER.lock().unwrap().take().expect("handler ran");
    assert_eq!(
        result.expect("split send") as usize,
        SPLIT_LEN,
        "the length passed"
    );
    // At least: under `cargo test` the other tests in this binary admit
    // sends in the same process. Under nextest, which runs each test in its
    // own process, the count is exact.
    assert!(
        admitted >= SPLIT_LEN.div_ceil(PIECE) as u64,
        "admitted in {PIECE}-byte pieces: {admitted}"
    );
    let mut want = pattern(SPLIT_LEN);
    want.extend_from_slice(b"END");
    assert!(got == want, "got {} bytes, want {}", got.len(), want.len());
}

// ── Larger than the pool ────────────────────────────────────────────────

static LARGE: Mutex<Option<std::io::Result<u32>>> = Mutex::new(None);

struct Large;

impl AsyncEventHandler for Large {
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            if !go(&mut conn).await {
                return;
            }
            let data = pattern(LARGE_LEN);
            // `send_admitted` resolves once the last piece is queued, with a
            // completion that reports the whole length.
            let result = match conn.send_admitted(&data).await {
                Ok(done) => done.await,
                Err(e) => Err(e),
            };
            *LARGE.lock().unwrap() = Some(result);
            conn.close();
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        Large
    }
}

/// The client starts reading late, so pieces fill the socket and are sent
/// short before the rest of them follow.
#[test]
fn a_send_larger_than_the_pool_is_sent_and_a_short_piece_keeps_its_place() {
    let got = run::<Large>(Duration::from_millis(200));
    let result = LARGE.lock().unwrap().take().expect("handler ran");
    assert_eq!(
        result.expect("larger than the pool") as usize,
        LARGE_LEN,
        "the length passed, not the last piece's"
    );
    assert!(
        got == pattern(LARGE_LEN),
        "got {} bytes, want {LARGE_LEN} in order",
        got.len()
    );
}

// ── No send between pieces ──────────────────────────────────────────────

struct VecGuard(Vec<u8>);

impl SendGuard for VecGuard {
    fn as_bytes(&self) -> &[u8] {
        &self.0
    }
    fn region(&self) -> RegionId {
        RegionId::UNREGISTERED
    }
}

/// Whether the split send was between pieces, and the kinds of the plain
/// send, the guard-only batch and the copy batch made then.
type Between = (
    bool,
    Option<ErrorKind>,
    Option<ErrorKind>,
    Option<ErrorKind>,
);
static BETWEEN: Mutex<Option<Between>> = Mutex::new(None);

struct NoInterleave;

impl AsyncEventHandler for NoInterleave {
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            if !go(&mut conn).await {
                return;
            }
            let data = pattern(LARGE_LEN);
            let mut split = pin!(conn.send_backpressured(&data));
            // The first poll admits pieces until the pool is full and waits
            // for the next: the send is between pieces.
            let pending = poll_once(&mut split).await;
            let plain = conn.send(b"PLAIN").err().map(|e| e.kind());
            let guard = GuardBox::new(VecGuard(vec![b'G'; 8192]));
            let guarded = conn
                .send_parts()
                .submit_batch(vec![SendPart::Guard(guard)])
                .err()
                .map(|e| e.kind());
            let copied = conn
                .send_parts()
                .submit_batch(vec![SendPart::Copy(b"COPY")])
                .err()
                .map(|e| e.kind());
            *BETWEEN.lock().unwrap() = Some((pending, plain, guarded, copied));
            // A second bounded send waits behind the rest of the pieces.
            let mut after = pin!(conn.send_backpressured(b"AFTER"));
            assert!(poll_once(&mut after).await, "AFTER waits");
            split.await.expect("split send");
            after.await.expect("AFTER");
            conn.close();
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        NoInterleave
    }
}

#[test]
fn no_send_lands_between_the_pieces_of_a_split_send() {
    let got = run::<NoInterleave>(Duration::from_millis(100));
    let (pending, plain, guarded, copied) = BETWEEN.lock().unwrap().take().expect("handler ran");
    assert!(pending, "the split send was between pieces");
    // The refusal a non-waiting send gets behind a waiting bounded send.
    assert_eq!(plain, Some(ErrorKind::Other), "plain send refused");
    assert_eq!(guarded, Some(ErrorKind::Other), "guard-only batch refused");
    assert_eq!(copied, Some(ErrorKind::Other), "copy batch refused");
    let mut want = pattern(LARGE_LEN);
    want.extend_from_slice(b"AFTER");
    assert!(
        got == want,
        "got {} bytes, want the whole message then AFTER ({} bytes)",
        got.len(),
        want.len()
    );
}

// ── Dropped between pieces ──────────────────────────────────────────────

/// The bytes the first poll of a split send larger than the pool queues: the
/// pieces that fit the pool, 64 / 4 of them.
const DROPPED_PREFIX: usize = (SLOTS as usize / 4) * PIECE;

/// What every send after the drop is refused with: the kind of the plain
/// `EPIPE`, and a message naming the bytes queued and the message's length.
fn truncated_message() -> String {
    format!(
        "write half shut: a split send was cancelled after {DROPPED_PREFIX} of {LARGE_LEN} bytes"
    )
}

/// An entry point's refusal: its name, kind and message.
type Refusal = (&'static str, ErrorKind, String);

fn refusal(name: &'static str, e: std::io::Error) -> Refusal {
    (name, e.kind(), e.to_string())
}

/// Start a split send larger than the pool, poll it once and drop it between
/// pieces; report whether it was pending.
async fn drop_between_pieces(conn: &mut Connection) -> bool {
    let data = pattern(LARGE_LEN);
    let mut split = pin!(conn.send_backpressured(&data));
    poll_once(&mut split).await
}

/// Wait until every pool slot is free again; false after 10 s.
async fn slots_returned() -> bool {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(10) {
        if ringline::send_admission_counters().main_free == u64::from(SLOTS) {
            return true;
        }
        ringline::sleep(Duration::from_millis(2)).await;
    }
    false
}

/// Whether the send was between pieces, the refusals of the sends made
/// after the drop, and whether every slot came back.
static DROPPED: Mutex<Option<(bool, Vec<Refusal>, bool)>> = Mutex::new(None);

struct Dropped;

impl AsyncEventHandler for Dropped {
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            if !go(&mut conn).await {
                return;
            }
            let pending = drop_between_pieces(&mut conn).await;
            let mut refused = Vec::new();
            let mut push = |name, r: std::io::Result<_>| {
                if let Err(e) = r {
                    refused.push(refusal(name, e));
                }
            };
            push("send", conn.send(b"LATE").map(|_| ()));
            push(
                "forward_recv_buf",
                conn.forward_recv_buf(b"LATE").map(|_| ()),
            );
            push(
                "submit_batch",
                conn.send_parts()
                    .submit_batch(vec![SendPart::Copy(b"LATE")])
                    .map(|_| ()),
            );
            push(
                "build",
                conn.send_parts()
                    .build(|b| b.copy(b"LATE").submit())
                    .map(|_| ()),
            );
            push(
                "send_backpressured",
                conn.send_backpressured(b"LATE").await.map(|_| ()),
            );
            push(
                "send_admitted",
                conn.send_admitted(b"LATE").await.map(|_| ()),
            );
            // The queued pieces go out as the client reads; then every slot
            // is free.
            let returned = slots_returned().await;
            let (mut tx, mut rx) = conn.split();
            push(
                "forward_to_conn",
                rx.forward_to_conn(&mut tx, 1)
                    .await
                    .map(|_| ())
                    .map_err(std::io::Error::from),
            );
            *DROPPED.lock().unwrap() = Some((pending, refused, returned));
            tx.close();
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        Dropped
    }
}

#[test]
fn dropping_a_split_send_between_pieces_returns_its_slots_and_shuts_the_write_half() {
    let got = run::<Dropped>(Duration::from_millis(100));
    let (pending, refused, returned) = DROPPED.lock().unwrap().take().expect("handler ran");
    assert!(pending, "the split send was between pieces");
    let names: Vec<_> = refused.iter().map(|r| r.0).collect();
    assert_eq!(
        names,
        [
            "send",
            "forward_recv_buf",
            "submit_batch",
            "build",
            "send_backpressured",
            "send_admitted",
            "forward_to_conn",
        ],
        "every send after the drop is refused"
    );
    for (name, kind, msg) in &refused {
        assert_eq!(*kind, ErrorKind::BrokenPipe, "{name}");
        assert_eq!(*msg, truncated_message(), "{name}");
    }
    assert!(returned, "every pool slot came back");
    assert_eq!(got.len(), DROPPED_PREFIX, "the queued pieces, then the FIN");
    assert!(
        got == pattern(LARGE_LEN)[..DROPPED_PREFIX],
        "a prefix of the message"
    );
}

/// The refusal of a `ConnStream` write after a split send was dropped
/// between pieces.
static DROPPED_STREAM: Mutex<Option<(bool, Option<Refusal>)>> = Mutex::new(None);

struct DroppedStream;

impl AsyncEventHandler for DroppedStream {
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            use futures_util::AsyncWriteExt;
            if !go(&mut conn).await {
                return;
            }
            let pending = drop_between_pieces(&mut conn).await;
            let mut stream = ringline::ConnStream::new(conn);
            let refused = stream
                .write(b"LATE")
                .await
                .err()
                .map(|e| refusal("ConnStream::write", e));
            *DROPPED_STREAM.lock().unwrap() = Some((pending, refused));
            stream.send_half().close();
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        DroppedStream
    }
}

#[test]
fn a_conn_stream_write_after_a_dropped_split_send_names_the_truncation() {
    let got = run::<DroppedStream>(Duration::from_millis(100));
    let (pending, refused) = DROPPED_STREAM.lock().unwrap().take().expect("handler ran");
    assert!(pending, "the split send was between pieces");
    let (_, kind, msg) = refused.expect("the write is refused");
    assert_eq!(kind, ErrorKind::BrokenPipe);
    assert_eq!(msg, truncated_message());
    assert_eq!(got.len(), DROPPED_PREFIX, "the queued pieces, then the FIN");
}

// ── Shut or aborted between pieces ──────────────────────────────────────

/// Whether the split send was pending after its first poll, and what `send`
/// and `forward_recv_buf` returned after `shutdown_write` (index 0) or
/// `abort` (index 1) between its pieces.
type Refusals = (bool, Option<std::io::Error>, Option<std::io::Error>);
static ENDED_BETWEEN: Mutex<[Option<Refusals>; 2]> = Mutex::new([None, None]);

/// Starts a split send larger than the pool, and after its first poll shuts
/// the write half (`ABORT` false) or aborts the connection (`ABORT` true).
struct EndBetween<const ABORT: bool>;

impl<const ABORT: bool> AsyncEventHandler for EndBetween<ABORT> {
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            if !go(&mut conn).await {
                return;
            }
            let data = pattern(LARGE_LEN);
            let mut split = pin!(conn.send_backpressured(&data));
            let pending = poll_once(&mut split).await;
            if ABORT {
                conn.abort();
            } else {
                conn.shutdown_write();
            }
            let send = conn.send(b"x").err();
            let fwd = conn.forward_recv_buf(b"x").err();
            ENDED_BETWEEN.lock().unwrap()[ABORT as usize] = Some((pending, send, fwd));
            let _ = split.await;
            conn.close();
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        EndBetween
    }
}

/// After `shutdown_write` between pieces, every send entry point returns the
/// `EPIPE` that `shutdown_write` documents, not the refusal that guards the
/// pieces.
#[test]
fn sends_after_shutdown_write_between_pieces_fail_with_broken_pipe() {
    let _ = run::<EndBetween<false>>(Duration::from_millis(50));
    let (pending, send, fwd) = ENDED_BETWEEN.lock().unwrap()[0].take().unwrap();
    assert!(pending, "the send was split and between pieces");
    // An explicit `shutdown_write` is not a cancellation: the plain `EPIPE`,
    // whose message names no split send.
    for (name, e) in [("send", send), ("forward_recv_buf", fwd)] {
        let e = e.unwrap_or_else(|| panic!("{name} is refused"));
        assert_eq!(e.kind(), ErrorKind::BrokenPipe, "{name}");
        assert_eq!(e.raw_os_error(), Some(libc::EPIPE), "{name}: {e}");
    }
}

/// After `abort` between pieces, sends fail with `ConnectionAborted`.
#[test]
fn sends_after_abort_between_pieces_fail_with_connection_aborted() {
    let (shutdown, handles) = RinglineBuilder::new(config())
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<EndBetween<true>>()
        .expect("launch failed");
    let addr = shutdown.bound_addr().expect("bound_addr").to_string();
    wait_for_server(&addr);
    let mut stream = TcpStream::connect(&addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    stream.write_all(b"g").unwrap();
    // An abort resets the connection and sends no FIN, so the read ends in
    // an error, not at EOF.
    let mut got = Vec::new();
    let end = stream.read_to_end(&mut got);
    let deadline = Instant::now() + Duration::from_secs(10);
    while ENDED_BETWEEN.lock().unwrap()[1].is_none() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    shutdown.shutdown();
    common::join_workers(&shutdown, handles);
    let (pending, send, fwd) = ENDED_BETWEEN.lock().unwrap()[1].take().unwrap();
    assert!(pending, "the send was split and between pieces");
    assert_eq!(
        send.map(|e| e.kind()),
        Some(ErrorKind::ConnectionAborted),
        "send"
    );
    assert_eq!(
        fwd.map(|e| e.kind()),
        Some(ErrorKind::ConnectionAborted),
        "forward_recv_buf"
    );
    assert!(end.is_err(), "a reset, not a FIN: {end:?}");
}
