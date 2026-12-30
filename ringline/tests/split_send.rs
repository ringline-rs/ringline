#![allow(clippy::manual_async_fn)]
//! A bounded send whose cost is a large share of the send pool is admitted in
//! pieces (RINGLINE-72): its bytes arrive in order and whole, no other send on
//! the connection lands between two pieces, a send larger than the pool is
//! sent, a waiting batch made between pieces follows them, and dropping the
//! send between pieces returns every slot and shuts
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
use std::sync::atomic::{AtomicBool, Ordering};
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
    run_until::<H>(read_delay, || true)
}

/// [`run`], waiting up to 20 s after EOF for `recorded` to hold before
/// shutting the runtime down. A handler whose write half shuts before it
/// records its result (a split send dropped between pieces) delivers the
/// FIN first, and the shutdown would otherwise stop the handler before it
/// records anything.
fn run_until<H: AsyncEventHandler>(read_delay: Duration, recorded: impl Fn() -> bool) -> Vec<u8> {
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
    let deadline = Instant::now() + Duration::from_secs(20);
    while !recorded() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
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

// ── A waiting guard-only batch between pieces ───────────────────────────

/// The bytes of the guard-only batch: above `send_zc_threshold` (4096), so
/// on io_uring it takes no pool slot and would be submitted at once.
const GUARD_LEN: usize = 8192;

/// Whether the split send was between pieces, whether the batch then waited,
/// and the results of the split send and the batch.
type GuardBehind = (bool, bool, std::io::Result<u32>, std::io::Result<u32>);
static GUARD_BEHIND: Mutex<Option<GuardBehind>> = Mutex::new(None);

struct GuardBatchBehind;

impl AsyncEventHandler for GuardBatchBehind {
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            if !go(&mut conn).await {
                return;
            }
            let data = pattern(LARGE_LEN);
            let mut split = pin!(conn.send_backpressured(&data));
            let pending = poll_once(&mut split).await;
            let guard = GuardBox::new(VecGuard(vec![b'G'; GUARD_LEN]));
            let mut batch = pin!(
                conn.send_parts()
                    .submit_batch_admitted(vec![SendPart::Guard(guard)])
            );
            // Keep a result the first poll resolves to: polling the future
            // again after that panics.
            let mut early = None;
            let batch_waited = std::future::poll_fn(|cx| {
                Poll::Ready(match batch.as_mut().poll(cx) {
                    Poll::Pending => true,
                    Poll::Ready(r) => {
                        early = Some(r);
                        false
                    }
                })
            })
            .await;
            let split_result = split.await;
            let admitted = match early {
                Some(r) => r,
                None => batch.await,
            };
            let batch_result = match admitted {
                Ok((_n, sent)) => sent.await,
                Err(refused) => Err(refused.error),
            };
            *GUARD_BEHIND.lock().unwrap() =
                Some((pending, batch_waited, split_result, batch_result));
            conn.close();
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        GuardBatchBehind
    }
}

/// A guard-only `submit_batch_admitted` made between pieces waits behind the
/// rest of them, on io_uring too, where such a batch takes no pool slot.
#[test]
fn a_guard_only_admitted_batch_between_pieces_waits_behind_them() {
    let got = run::<GuardBatchBehind>(Duration::from_millis(100));
    let (pending, batch_waited, split_result, batch_result) =
        GUARD_BEHIND.lock().unwrap().take().expect("handler ran");
    assert!(pending, "the split send was between pieces");
    assert!(batch_waited, "the batch waited");
    assert_eq!(split_result.expect("split send") as usize, LARGE_LEN);
    assert_eq!(batch_result.expect("guard-only batch") as usize, GUARD_LEN);
    let mut want = pattern(LARGE_LEN);
    want.extend(std::iter::repeat_n(b'G', GUARD_LEN));
    assert!(
        got == want,
        "got {} bytes, want the whole message then the batch ({} bytes)",
        got.len(),
        want.len()
    );
}

// ── A short guard-only batch that passes a head under `Budget` ──────────

/// The pool for [`a_short_guard_only_batch_passing_a_head_is_charged_its_slot`]:
/// 128 slots of 4096 bytes, so a split send's pieces cost 128 / 16 = 8 slots.
const BUDGET_POOL: u16 = 128;
/// The `Budget` allowance: one piece, or the idler's send.
const BUDGET_SLOTS: u16 = 8;
/// The bytes of one piece in that pool: 8 slots.
const BUDGET_PIECE: usize = 8 * SLOT as usize;
/// 33 slots, so split (more than 32 and more than 128 / 4) into four full
/// pieces and a last piece of 100 bytes.
const BUDGET_SPLIT_LEN: usize = 4 * BUDGET_PIECE + 100;
/// The pieces of that send.
const BUDGET_PIECES: u64 = BUDGET_SPLIT_LEN.div_ceil(BUDGET_PIECE) as u64;
/// The guard-only batch: below `send_zc_threshold` (4096) and within one
/// slot, so on io_uring it is gathered into a slot when one is free.
const SHORT_GUARD_LEN: usize = 1000;

/// What [`BudgetPasser`] saw, for the test thread to check.
#[derive(Debug, Default)]
struct BudgetSeen {
    /// The head on the stalled connection waited on its first poll.
    head_waited: bool,
    /// The batch made between pieces waited on its first poll.
    batch_waited_behind_pieces: bool,
    /// The split send's result.
    split: Option<Result<u32, String>>,
    /// Whether the idler's send and the batch each passed the head.
    idler_passed: Option<bool>,
    batch_passed: Option<bool>,
    /// The results of the idler's send and the batch.
    idler: Option<Result<u32, String>>,
    batch: Option<Result<u32, String>>,
    /// The head still waited at the end.
    head_waited_last: bool,
    /// The worker's admission counters once both sends were admitted.
    counters: Option<ringline::SendAdmissionCounters>,
    /// Why the task gave up, if it did.
    failed: Option<String>,
}

static BUDGET_SEEN: Mutex<Option<BudgetSeen>> = Mutex::new(None);

/// The test thread's listeners: the stalled connection's peer and the
/// idler's, neither of which reads.
static BUDGET_PEERS: Mutex<Option<(std::net::SocketAddr, std::net::SocketAddr)>> = Mutex::new(None);

fn settled(r: std::io::Result<u32>) -> Result<u32, String> {
    r.map_err(|e| format!("{:?}: {e}", e.kind()))
}

/// Poll `fut` from the calling task until it resolves or 10 s pass,
/// sleeping 1 ms between polls so the worker runs its completions.
async fn poll_until_ready<F: Future + Unpin>(fut: &mut F) -> Option<F::Output> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let poll =
            std::future::poll_fn(|cx| Poll::Ready(std::pin::Pin::new(&mut *fut).poll(cx))).await;
        if let Poll::Ready(out) = poll {
            return Some(out);
        }
        if Instant::now() >= deadline {
            return None;
        }
        ringline::sleep(Duration::from_millis(1)).await;
    }
}

struct BudgetPasser;

impl AsyncEventHandler for BudgetPasser {
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            if !go(&mut conn).await {
                return;
            }
            let seen = budget_pass(&mut conn).await;
            *BUDGET_SEEN.lock().unwrap() = Some(seen);
            conn.close();
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        BudgetPasser
    }
}

/// See [`a_short_guard_only_batch_passing_a_head_is_charged_its_slot`].
async fn budget_pass(conn: &mut Connection) -> BudgetSeen {
    static HELD: [u8; 32 * SLOT as usize] = [1; 32 * SLOT as usize];
    static HEAD: [u8; 16 * SLOT as usize] = [2; 16 * SLOT as usize];
    static IDLER: [u8; BUDGET_PIECE] = [3; BUDGET_PIECE];
    let mut seen = BudgetSeen::default();
    let (stalled_addr, idler_addr) = BUDGET_PEERS.lock().unwrap().expect("peers");
    let mut stalled = ringline::connect(stalled_addr)
        .await
        .expect("connect the stalled peer");
    let mut idler = ringline::connect(idler_addr)
        .await
        .expect("connect the idler");

    // Fill the stalled connection's socket, then hold 119 of the 128 slots
    // in bounded sends queued behind it (each admitted whole, as the head).
    conn_fill(&mut stalled);
    let mut held = Vec::new();
    for slots in [32, 32, 32, 23] {
        let data = &HELD[..slots * SLOT as usize];
        held.push(
            stalled
                .send_admitted(data)
                .await
                .expect("held send admitted"),
        );
    }

    // The split send: its first poll admits one piece into the 9 free
    // slots. The batch then waits behind the rest of the pieces.
    let data = pattern(BUDGET_SPLIT_LEN);
    let mut split = pin!(conn.send_backpressured(&data));
    let guard = GuardBox::new(VecGuard(vec![b'G'; SHORT_GUARD_LEN]));
    let mut batch = pin!(
        conn.send_parts()
            .submit_batch_admitted(vec![SendPart::Guard(guard)])
    );
    let mut head = pin!(stalled.send_admitted(&HEAD));
    // Pieces are admitted only inside a poll of the split send, one at a
    // time (9 free slots hold one 8-slot piece), so a poll after which the
    // connection holds more slots than before admitted one. Counted per
    // connection: the process-wide `admitted` counter also counts the
    // admissions of tests running beside this one.
    let mut pieces = 0u64;
    let held_before = conn.send_pool_held();
    let split_pending = poll_once(&mut split).await;
    if conn.send_pool_held() > held_before {
        pieces += 1;
    }
    if !split_pending {
        seen.failed = Some("the split send finished on its first poll".into());
        return seen;
    }
    seen.batch_waited_behind_pieces = poll_once(&mut batch).await;
    if !seen.batch_waited_behind_pieces {
        seen.failed = Some("the batch did not wait behind the pieces".into());
        return seen;
    }

    // Admit pieces as the head until the second-to-last waits, then queue
    // the head on the stalled connection behind it: the last piece is
    // queued behind the head, and so is the batch behind it. The head needs
    // 16 slots and at most 9 are ever free, so it waits throughout. The
    // last piece (one slot) passes it.
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut head_queued = false;
    let split_done = loop {
        if !head_queued && pieces == BUDGET_PIECES - 2 {
            seen.head_waited = poll_once(&mut head).await;
            head_queued = true;
        }
        let held_before = conn.send_pool_held();
        match std::future::poll_fn(|cx| Poll::Ready(split.as_mut().poll(cx))).await {
            Poll::Ready(r) => break settled(r),
            Poll::Pending => {}
        }
        if conn.send_pool_held() > held_before {
            pieces += 1;
        }
        if Instant::now() >= deadline {
            seen.failed = Some(format!(
                "the split send did not finish: {pieces} pieces admitted, head queued {head_queued}"
            ));
            return seen;
        }
        ringline::sleep(Duration::from_millis(1)).await;
    };
    seen.split = Some(split_done);
    if !head_queued {
        seen.failed = Some("the head was never queued".into());
        return seen;
    }

    // The idler's send (eight slots, the whole allowance) and the batch,
    // on idle connections behind the waiting head, both pass it. With the
    // batch charged its gathered slot they cannot hold their slots at once.
    let mut idler_send = pin!(idler.send_admitted(&IDLER));
    let Some(idler_admitted) = poll_until_ready(&mut idler_send).await else {
        seen.failed = Some("the idler's send was not admitted".into());
        return seen;
    };
    let idler_completion = match idler_admitted {
        Ok(c) => c,
        Err(e) => {
            seen.idler = Some(settled(Err(e)));
            return seen;
        }
    };
    seen.idler_passed = Some(idler_completion.passed_head());
    let Some(batch_admitted) = poll_until_ready(&mut batch).await else {
        seen.failed = Some("the batch was not admitted".into());
        return seen;
    };
    let batch_completion = match batch_admitted {
        Ok((_n, c)) => c,
        Err(refused) => {
            seen.batch = Some(settled(Err(refused.error)));
            return seen;
        }
    };
    seen.batch_passed = Some(batch_completion.passed_head());
    seen.counters = Some(ringline::send_admission_counters());
    seen.idler = Some(settled(idler_completion.await));
    seen.batch = Some(settled(batch_completion.await));
    seen.head_waited_last = poll_once(&mut head).await;
    stalled.abort();
    drop(held);
    seen
}

/// One fill guard's length. A zero-copy send is charged whole to
/// `RLIMIT_MEMLOCK` until its notification, so this stays under an 8 MiB
/// limit; a later guard that finds the limit taken by earlier ones goes out
/// as a plain send, which stalls all the same.
const FILL_GUARD_LEN: usize = 4 << 20;

/// Queue guard sends on `conn` that add up to more than the kernel takes
/// while the peer reads nothing ([`common::stalled_send_len`]), so that every
/// send queued behind them holds its slot.
fn conn_fill(conn: &mut Connection) {
    let mut left = common::stalled_send_len();
    while left > 0 {
        let len = left.min(FILL_GUARD_LEN);
        left -= len;
        let guard = GuardBox::new(VecGuard(vec![7; len]));
        conn.send_parts()
            .build(|b| b.guard(guard).submit())
            .expect("fill accepted");
    }
}

/// Under `Budget { slots: 8 }`, a short guard-only `submit_batch_admitted`
/// made between the pieces of a split send waits behind them, and then
/// passes a head that does not fit, while another send that passed the head
/// holds the whole allowance. On io_uring the batch is gathered into a pool
/// slot, so admission charges it that slot: the sends that passed the head
/// never hold more than 8 slots (RINGLINE-79). Charged no slot, it passed
/// beside the idler's send and they held 9.
///
/// The pool is 128 slots. A connection whose peer does not read holds 119
/// of them behind a full socket, and its head needs 16. The split send's
/// pieces cost 8 slots; the last one passes the head. The idler's send
/// costs 8 slots, on a connection whose peer does not read but has room.
#[test]
fn a_short_guard_only_batch_passing_a_head_is_charged_its_slot() {
    use std::net::TcpListener;
    *BUDGET_SEEN.lock().unwrap() = None;
    let stalled = TcpListener::bind("127.0.0.1:0").expect("bind the stalled peer");
    let idler = TcpListener::bind("127.0.0.1:0").expect("bind the idler");
    *BUDGET_PEERS.lock().unwrap() =
        Some((stalled.local_addr().unwrap(), idler.local_addr().unwrap()));
    // Neither thread is joined: each holds its connection unread until
    // released, or for 30 s.
    let (release_stalled, stalled_held) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        let (_stream, _) = stalled.accept().expect("accept the stalled peer");
        let _ = stalled_held.recv_timeout(Duration::from_secs(30));
    });
    let (release_idler, idler_held) = std::sync::mpsc::channel::<()>();
    std::thread::spawn(move || {
        let (_stream, _) = idler.accept().expect("accept the idler");
        let _ = idler_held.recv_timeout(Duration::from_secs(30));
    });

    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(256)
        .max_connections(16)
        .send_pool(BUDGET_POOL, SLOT)
        .send_admission_order(ringline::SendAdmissionOrder::Budget {
            slots: BUDGET_SLOTS,
        })
        .build()
        .expect("valid config");
    let (shutdown, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<BudgetPasser>()
        .expect("launch failed");
    let addr = shutdown.bound_addr().expect("bound_addr").to_string();
    wait_for_server(&addr);
    let mut stream = TcpStream::connect(&addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    stream.write_all(b"g").unwrap();
    let mut got = Vec::new();
    let read = stream.read_to_end(&mut got);
    let _ = release_stalled.send(());
    let _ = release_idler.send(());
    shutdown.shutdown();
    common::join_workers(&shutdown, handles);

    let seen = BUDGET_SEEN.lock().unwrap().take().expect("handler ran");
    assert_eq!(seen.failed, None, "{seen:?}");
    read.expect("read to EOF");
    assert!(seen.batch_waited_behind_pieces, "{seen:?}");
    assert!(seen.head_waited, "{seen:?}");
    assert!(seen.head_waited_last, "{seen:?}");
    assert_eq!(seen.split, Some(Ok(BUDGET_SPLIT_LEN as u32)), "{seen:?}");
    assert_eq!(seen.idler, Some(Ok(BUDGET_PIECE as u32)), "{seen:?}");
    assert_eq!(seen.batch, Some(Ok(SHORT_GUARD_LEN as u32)), "{seen:?}");
    assert_eq!(seen.idler_passed, Some(true), "{seen:?}");
    assert_eq!(seen.batch_passed, Some(true), "{seen:?}");
    let counters = seen.counters.expect("counters");
    assert!(
        counters.passing_held_max <= u64::from(BUDGET_SLOTS),
        "sends that passed the head held {} slots, more than the allowance of {BUDGET_SLOTS}: \
         {counters:?}",
        counters.passing_held_max
    );
    // The last piece, the idler's send and the batch.
    assert_eq!(counters.passing_admissions, 3, "{counters:?}");
    // 1 + 8 + 1: the batch is charged the slot it is gathered into.
    assert_eq!(counters.passing_slots, 10, "{counters:?}");
    let mut want = pattern(BUDGET_SPLIT_LEN);
    want.extend(std::iter::repeat_n(b'G', SHORT_GUARD_LEN));
    assert!(
        got == want,
        "got {} bytes, want the whole message then the batch ({} bytes)",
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
    format!("write half shut: a split send stopped after {DROPPED_PREFIX} of {LARGE_LEN} bytes")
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
    let got = run_until::<Dropped>(Duration::from_millis(100), || {
        DROPPED.lock().unwrap().is_some()
    });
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
    let got = run_until::<DroppedStream>(Duration::from_millis(100), || {
        DROPPED_STREAM.lock().unwrap().is_some()
    });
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

// ── Forwards against a split send ───────────────────────────────────────

/// Whether the split send was between pieces after its first poll, its
/// result, and the forward's result (the error's kind, if it failed).
type FwdResult = (bool, Result<(), String>, Result<(), ErrorKind>);

static FWD_BETWEEN: Mutex<Option<FwdResult>> = Mutex::new(None);

/// The message of [`FwdBetween`]: more than a loopback socket's send and
/// receive buffers take from a peer that does not read (Linux's `tcp_wmem`
/// maximum is 4 MiB), so the send is still between pieces when the
/// forward's bytes arrive. At 2 MiB the message went into the buffers first
/// on io_uring and the test passed without the split refusal.
const FWD_LEN: usize = 16 * 1024 * 1024;

/// A forward installed before the split send's first poll, which the
/// borrow rules allow since `send_backpressured` does not hold the half.
struct FwdBetween;

impl AsyncEventHandler for FwdBetween {
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            if !go(&mut conn).await {
                return;
            }
            let data = pattern(FWD_LEN);
            let (mut tx, mut rx) = conn.split();
            {
                let split = tx.send_backpressured(&data);
                let mut split = Box::pin(split);
                let mut fwd = std::pin::pin!(rx.forward_to_conn(&mut tx, 3));
                let pending = poll_once(&mut split).await;
                let (split, fwd) = futures_util::future::join(split, fwd.as_mut()).await;
                *FWD_BETWEEN.lock().unwrap() = Some((
                    pending,
                    split.map(|_| ()).map_err(|e| e.to_string()),
                    fwd.map(|_| ()).map_err(|e| std::io::Error::from(e).kind()),
                ));
            }
            tx.close();
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        FwdBetween
    }
}

/// A chunk that reaches the sink while the split send is between pieces is
/// refused: the forward fails with the refusal a plain send gets there
/// (`Other`), its bytes never reach the peer, and the message arrives whole.
#[test]
fn a_forward_installed_before_a_split_send_does_not_land_between_pieces() {
    let (shutdown, handles) = RinglineBuilder::new(config())
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<FwdBetween>()
        .expect("launch failed");
    let addr = shutdown.bound_addr().expect("bound_addr").to_string();
    wait_for_server(&addr);
    let mut stream = TcpStream::connect(&addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    stream.write_all(b"g").unwrap();
    // Send the forward's bytes only once the message has begun to arrive:
    // the split send is then between pieces, since the message is larger
    // than the socket buffers take. Sent after a fixed sleep instead, they
    // could arrive in the go byte's receive under load, where `go` consumed
    // them and the forward waited for bytes that never came ("handler ran"
    // after the read timeout, RINGLINE-182).
    let mut got = vec![0u8; 1];
    stream
        .read_exact(&mut got)
        .expect("the message's first byte");
    stream.write_all(b"FWD").unwrap();
    let _ = stream.read_to_end(&mut got);
    shutdown.shutdown();
    common::join_workers(&shutdown, handles);
    let (pending, split, fwd) = FWD_BETWEEN.lock().unwrap().take().expect("handler ran");
    let pos = got.windows(3).position(|w| w == b"FWD");
    assert!(pending, "the split send was between pieces");
    assert_eq!(split, Ok(()));
    assert!(
        pos.is_none() || pos == Some(FWD_LEN),
        "forwarded bytes landed inside the message at {pos:?}"
    );
    assert_eq!(&got[..FWD_LEN], &pattern(FWD_LEN)[..]);
    eprintln!("forward: {fwd:?}, its bytes at {pos:?}");
    assert_eq!(fwd, Err(ErrorKind::Other), "the split refusal");
    assert_eq!(pos, None);
}

/// The forward's error: its kind, `raw_os_error()` and message.
static FWD_AFTER: Mutex<Option<(ErrorKind, Option<i32>, String)>> = Mutex::new(None);

/// A forward running when the split send is dropped between pieces.
struct FwdAfterDrop;

impl AsyncEventHandler for FwdAfterDrop {
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            if !go(&mut conn).await {
                return;
            }
            let data = pattern(FWD_LEN);
            let (mut tx, mut rx) = conn.split();
            {
                let mut split = Box::pin(tx.send_backpressured(&data));
                let mut fwd = std::pin::pin!(rx.forward_to_conn(&mut tx, 3));
                assert!(poll_once(&mut split).await);
                drop(split);
                let r = fwd.as_mut().await;
                let e = std::io::Error::from(r.unwrap_err());
                *FWD_AFTER.lock().unwrap() = Some((e.kind(), e.raw_os_error(), e.to_string()));
            }
            tx.close();
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        FwdAfterDrop
    }
}

/// The forward's next chunk is refused with the truncation message the
/// other sends get, not a plain `EPIPE`.
#[test]
fn a_running_forward_after_a_dropped_split_send_names_the_truncation() {
    let (shutdown, handles) = RinglineBuilder::new(config())
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<FwdAfterDrop>()
        .expect("launch failed");
    let addr = shutdown.bound_addr().expect("bound_addr").to_string();
    wait_for_server(&addr);
    let mut stream = TcpStream::connect(&addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    stream.write_all(b"g").unwrap();
    // Send the forward's bytes only once the message has begun to arrive:
    // sent earlier, they can share the go byte's receive, where `go`
    // consumes them. The dropped split send shuts the write half, so EOF
    // can arrive before the handler records the forward's result.
    let mut got = vec![0u8; 1];
    stream
        .read_exact(&mut got)
        .expect("the message's first byte");
    stream.write_all(b"FWD").unwrap();
    let _ = stream.read_to_end(&mut got);
    let deadline = Instant::now() + Duration::from_secs(20);
    while FWD_AFTER.lock().unwrap().is_none() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    shutdown.shutdown();
    common::join_workers(&shutdown, handles);
    let (kind, raw, msg) = FWD_AFTER.lock().unwrap().take().expect("handler ran");
    assert_eq!(kind, ErrorKind::BrokenPipe);
    assert_eq!(raw, None, "ringline's message, not the OS error");
    assert!(
        msg.starts_with("write half shut: a split send stopped after "),
        "{msg}"
    );
}

/// A peer reset closes the connection and drops its task, the split send
/// with it: whether the first connection's task ended, its result if it ran
/// to the end, and, on a second connection, whether every slot had come back
/// and whether a split send there arrived whole.
static RESET: Mutex<(bool, Option<String>, Option<bool>)> = Mutex::new((false, None, None));

/// Records that the task holding it ended, by return or by being dropped.
struct Ended;

impl Drop for Ended {
    fn drop(&mut self) {
        RESET.lock().unwrap().0 = true;
    }
}

struct ResetBetween;

impl AsyncEventHandler for ResetBetween {
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            if !go(&mut conn).await {
                return;
            }
            let data = pattern(LARGE_LEN);
            if RESET.lock().unwrap().0 {
                // The second connection.
                let returned = slots_returned().await;
                RESET.lock().unwrap().2 = Some(returned);
                let _ = conn.send_backpressured(&data).await;
                conn.close();
                return;
            }
            let _ended = Ended;
            let r = conn.send_backpressured(&data).await;
            let later = conn.send(b"x").err();
            RESET.lock().unwrap().1 = Some(format!(
                "split={:?} later={:?}",
                r.map(|_| ()).map_err(|e| e.to_string()),
                later.map(|e| (e.kind(), e.to_string()))
            ));
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        ResetBetween
    }
}

#[test]
fn a_peer_reset_between_pieces_ends_the_task_and_returns_the_slots() {
    use std::os::fd::AsRawFd;
    let (shutdown, handles) = RinglineBuilder::new(config())
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<ResetBetween>()
        .expect("launch failed");
    let addr = shutdown.bound_addr().expect("bound_addr").to_string();
    wait_for_server(&addr);
    let stream = TcpStream::connect(&addr).unwrap();
    (&stream).write_all(b"g").unwrap();
    std::thread::sleep(Duration::from_millis(200));
    let lin = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: `lin` outlives the call and the length is its size.
    unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            &lin as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        );
    }
    drop(stream);
    let deadline = Instant::now() + Duration::from_secs(10);
    while !RESET.lock().unwrap().0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut second = TcpStream::connect(&addr).unwrap();
    second
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    second.write_all(b"g").unwrap();
    let mut got = Vec::new();
    let _ = second.read_to_end(&mut got);
    shutdown.shutdown();
    common::join_workers(&shutdown, handles);
    let (ended, result, returned) = RESET.lock().unwrap().clone();
    assert!(ended, "the first connection's task did not end");
    if let Some(r) = result {
        assert!(
            !r.contains("cancelled"),
            "a reset is not a cancellation: {r}"
        );
    }
    assert_eq!(returned, Some(true), "every slot came back");
    assert!(
        got == pattern(LARGE_LEN),
        "the second split send arrived whole"
    );
}

// ── The connection's task ends between pieces ───────────────────────────

/// More than a peer that does not read lets the kernel buffer on loopback, so
/// the send is still between pieces when the connection's task ends.
const UNREAD_LEN: usize = 32 * 1024 * 1024;

/// What one `TaskEnds` run recorded.
struct TaskEndSeen {
    /// Set by the writer once its split send is pending, a piece waiting.
    waiting: AtomicBool,
    /// Whether the writer's send was still pending when the connection's
    /// task ended.
    pending_at_end: AtomicBool,
    /// Set as the connection's task ends.
    ended: AtomicBool,
    /// The writer's result, as a kind and a message.
    result: Mutex<Option<Result<u32, (ErrorKind, String)>>>,
}

impl TaskEndSeen {
    const fn new() -> Self {
        TaskEndSeen {
            waiting: AtomicBool::new(false),
            pending_at_end: AtomicBool::new(false),
            ended: AtomicBool::new(false),
            result: Mutex::new(None),
        }
    }

    /// Wait until the connection's task ends. The limit is long because the
    /// handler's own wait stretches on a loaded machine.
    fn wait_for_end(&self) {
        let deadline = Instant::now() + Duration::from_secs(60);
        while !self.ended.load(Ordering::SeqCst) {
            assert!(
                Instant::now() < deadline,
                "the connection's task did not end"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

/// One per `TaskEnds` type, so that tests run in one process do not share.
static TASK_ENDS: [TaskEndSeen; 4] = [const { TaskEndSeen::new() }; 4];

/// A handler whose spawned writer has a split send between pieces when the
/// handler returns, or panics (`PANIC`). With `OWNED` the handler owns both
/// halves, and they drop inside its last poll; otherwise the writer owns the
/// `SendHalf`.
struct TaskEnds<const PANIC: bool, const OWNED: bool>;

impl<const PANIC: bool, const OWNED: bool> TaskEnds<PANIC, OWNED> {
    fn seen() -> &'static TaskEndSeen {
        &TASK_ENDS[usize::from(PANIC) * 2 + usize::from(OWNED)]
    }
}

impl<const PANIC: bool, const OWNED: bool> AsyncEventHandler for TaskEnds<PANIC, OWNED> {
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            if !go(&mut conn).await {
                return;
            }
            let seen = Self::seen();
            let (mut tx, _rx) = conn.split();
            let data: &'static [u8] = pattern(UNREAD_LEN).leak();
            let split = tx.send_backpressured(data);
            let (writers, _handlers) = if OWNED {
                (None, Some(tx))
            } else {
                (Some(tx), None)
            };
            ringline::spawn(async move {
                let _tx = writers;
                let mut split = pin!(split);
                let pending = poll_once(&mut split).await;
                seen.waiting.store(pending, Ordering::SeqCst);
                let r = if pending {
                    split.await
                } else {
                    Err(std::io::Error::other("not split"))
                };
                *seen.result.lock().unwrap() = Some(r.map_err(|e| (e.kind(), e.to_string())));
            })
            .expect("spawn");
            while !seen.waiting.load(Ordering::SeqCst) {
                ringline::sleep(Duration::from_millis(1)).await;
            }
            // Let the pieces fill the socket, for longer than the send
            // backstop's 1 s interval (`SEND_BACKSTOP_INTERVAL`). A backstop
            // resend can take bytes while the peer is not reading. One made
            // after the close frees pool slots, and the waiting piece is then
            // admitted and refused with the same error, so the test would pass
            // without the task's end failing it. Then end with the writer's
            // next piece waiting for the pool.
            ringline::sleep(Duration::from_millis(1500)).await;
            seen.pending_at_end
                .store(seen.result.lock().unwrap().is_none(), Ordering::SeqCst);
            seen.ended.store(true, Ordering::SeqCst);
            if PANIC {
                panic!("the handler panics between pieces");
            }
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        TaskEnds
    }
}

/// The writer's send fails with the truncation's `BrokenPipe` when the
/// connection's task ends, without waiting for the peer to read; the peer
/// reads a prefix.
fn check_end_between<const PANIC: bool, const OWNED: bool>() {
    let seen = TaskEnds::<PANIC, OWNED>::seen();
    let (shutdown, handles) = RinglineBuilder::new(config())
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<TaskEnds<PANIC, OWNED>>()
        .expect("launch failed");
    let addr = shutdown.bound_addr().expect("bound_addr").to_string();
    wait_for_server(&addr);
    let mut stream = TcpStream::connect(&addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    stream.write_all(b"g").unwrap();
    // Do not read until the send has resolved, or 2 s have passed since the
    // connection's task ended. On macOS the socket takes more bytes about
    // 3.6 s after the task ends while the peer is not reading; the waiting
    // piece is then admitted and refused with the same error, so a longer
    // limit would pass without the task's end failing the send.
    seen.wait_for_end();
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut result = None;
    while result.is_none() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
        result = seen.result.lock().unwrap().clone();
    }
    let mut got = Vec::new();
    let _ = stream.read_to_end(&mut got);
    shutdown.shutdown();
    common::join_workers(&shutdown, handles);
    assert!(
        seen.waiting.load(Ordering::SeqCst),
        "the split send was between pieces"
    );
    assert!(
        seen.pending_at_end.load(Ordering::SeqCst),
        "the send was pending when the task ended"
    );
    let (kind, msg) = result
        .expect("the send resolved before the peer read")
        .expect_err("the send fails");
    assert_eq!(kind, ErrorKind::BrokenPipe, "{msg}");
    assert!(
        msg.starts_with("write half shut: a split send stopped after ")
            && msg.ends_with(&format!(" of {UNREAD_LEN} bytes")),
        "{msg}"
    );
    assert!(
        got.len() < UNREAD_LEN && got == pattern(UNREAD_LEN)[..got.len()],
        "a prefix of the message: {} bytes",
        got.len()
    );
}

/// The connection's task returns; the writer holds the `SendHalf`.
#[test]
fn a_split_send_waiting_when_the_connection_task_returns_fails() {
    check_end_between::<false, false>();
}

/// The connection's task panics; the writer holds the `SendHalf`.
#[test]
fn a_split_send_waiting_when_the_connection_task_panics_fails() {
    check_end_between::<true, false>();
}

/// The connection's task drops both halves as it returns, which requests the
/// close before the driver sees the task end.
#[test]
fn a_split_send_waiting_when_a_returning_connection_task_drops_both_halves_fails() {
    check_end_between::<false, true>();
}

/// The same when the panic's unwinding drops both halves.
#[test]
fn a_split_send_waiting_when_a_panicking_connection_task_drops_both_halves_fails() {
    check_end_between::<true, true>();
}
