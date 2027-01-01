//! A connection task's return takes effect while a task it spawned keeps
//! sending on the connection (RINGLINE-226).
//!
//! The connection task splits the connection and hands its `SendHalf` to a
//! writer task, which loops on awaited sends (`send`, or
//! `send_backpressured`). After a pause the connection task returns. The
//! return closes the connection: the writer must be refused, the peer must
//! see the end promptly, and the peer must receive exactly the bytes of
//! every send accepted before the return, in order.
//!
//! Before the fix, each send's completion woke the writer, whose next send
//! was accepted before the queue drained, so the close waited for as long
//! as the writer went on. TLS was not affected: the return queues a
//! close_notify, and later TLS sends are refused.
//!
//! A bounded send already waiting for send-pool capacity at the return,
//! with none of its bytes queued, keeps its place but does not hold the
//! close: it either resolves `Ok` and the peer gets all of it, or fails with
//! `ConnectionAborted` and the peer gets none of it; never `NotConnected`
//! and never a part. Two ways to leave it waiting: the connection's own
//! queued sends fill the pool (`bounded_sends_waiting_at_the_return_*`), or
//! another connection whose peer does not read fills it
//! (`a_bounded_send_waiting_behind_another_connection_*`), where the close
//! must not wait for the capacity. The waiting sends are not split: a split
//! send the close stops between pieces fails with `BrokenPipe`, and the peer
//! sees it truncated, as documented.

#![allow(clippy::manual_async_fn)]

use std::cell::RefCell;
use std::future::Future;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::pin::Pin;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, Connection, ParseResult, RinglineBuilder};

/// The tests share the handler's statics, so they run one at a time under
/// `cargo test` (nextest runs each in a process of its own).
static SERIAL: Mutex<()> = Mutex::new(());

/// What the connection task does before it returns.
static MODE: AtomicU8 = AtomicU8::new(0);
/// A writer looping on awaited `send`s.
const MODE_SEND: u8 = 0;
/// A writer looping on `send_backpressured`.
const MODE_BACKPRESSURED: u8 = 1;
/// Bounded sends left waiting for send-pool capacity at the return, behind
/// the connection's own queued sends.
const MODE_WAITING: u8 = 2;
/// A bounded send left waiting at the return behind a send on another
/// connection, whose peer does not read.
const MODE_WAITING_OTHER: u8 = 3;

/// When the connection task returned.
static RETURNED_AT: Mutex<Option<Instant>> = Mutex::new(None);
/// When the writer's send was refused or failed; `None` while it runs, or
/// if it gave up after `WRITER_LIMIT` still being accepted.
static WRITER_REFUSED_AT: Mutex<Option<Instant>> = Mutex::new(None);
/// What refused it.
static WRITER_ERROR: Mutex<Option<String>> = Mutex::new(None);
/// Writers that have ended, whatever the reason.
static WRITERS_DONE: AtomicUsize = AtomicUsize::new(0);
/// The bytes of every send the connection accepted, in the order accepted.
static ACCEPTED: Mutex<Vec<u8>> = Mutex::new(Vec::new());
/// In `MODE_WAITING` and `MODE_WAITING_OTHER`, the bounded sends that
/// were waiting at the return.
static WAITING_AT_RETURN: AtomicUsize = AtomicUsize::new(0);
/// What each bounded send waiting at the return resolved to: `"Ok"` (it
/// was admitted, with its whole length, and completed), the kind of the
/// error it failed with while waiting, or `"in flight: <kind>"` for one
/// admitted whose send then failed.
static WAITING_OUTCOMES: Mutex<Vec<String>> = Mutex::new(Vec::new());
/// `MODE_WAITING_OTHER`: when the filler connection's writer made the
/// bounded send it is waiting on, or `None` between sends.
static FILLER_WAITING_SINCE: Mutex<Option<Instant>> = Mutex::new(None);
/// `MODE_WAITING_OTHER`: the filler's writer has ended.
static FILLER_DONE: AtomicBool = AtomicBool::new(false);

/// The writer's send length.
const WRITE_LEN: usize = 1024;
/// The writer gives up after this long, still accepted.
const WRITER_LIMIT: Duration = Duration::from_secs(4);
/// How soon after the return the writer must be refused and the peer see
/// the end. Below `WRITER_LIMIT`, so a connection the writer keeps open
/// fails.
const PROMPT: Duration = Duration::from_secs(2);
const RUNS: usize = 3;

/// `MODE_WAITING`: the send pool, and the sends that fill it.
const POOL_SLOTS: u16 = 64;
const SLOT_SIZE: u32 = 16384;
const FILL_LEN: usize = 16384;
/// The bounded send queued behind the one that waits: 4 of the pool's 64
/// slots, below the 32 a send must exceed to be split.
const BIG_LEN: usize = 64 * 1024;
/// `MODE_WAITING_OTHER`: a filler send still waiting this long after it was
/// made shows the filler's peer has stopped taking bytes and the pool is
/// full.
const FILLER_STALLED: Duration = Duration::from_millis(1000);

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Polls the future it borrows once.
struct PollOnce<'f, F>(&'f mut F);

impl<F: Future + Unpin> Future for PollOnce<'_, F> {
    type Output = Poll<F::Output>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Poll::Ready(Pin::new(&mut *self.0).poll(cx))
    }
}

/// A buffer of `len` bytes of `b`, for a bounded send that outlives the
/// task that made it.
fn leaked(b: u8, len: usize) -> &'static [u8] {
    Box::leak(vec![b; len].into_boxed_slice())
}

fn record_refusal(e: std::io::Error) {
    *lock(&WRITER_REFUSED_AT) = Some(Instant::now());
    *lock(&WRITER_ERROR) = Some(format!("{:?}: {e}", e.kind()));
}

/// The writer of `MODE_SEND` and `MODE_BACKPRESSURED`.
async fn looping_writer(tx: Rc<RefCell<ringline::SendHalf>>, backpressured: bool) {
    let start = Instant::now();
    // Each send's bytes differ from the last's, so a send out of order
    // shows in the peer's stream.
    let mut n: u8 = 0;
    loop {
        if start.elapsed() > WRITER_LIMIT {
            break;
        }
        n = n.wrapping_add(1) % 200;
        let data = [n; WRITE_LEN];
        let err = if backpressured {
            let fut = tx.borrow_mut().send_backpressured(&data);
            match fut.await {
                Ok(_) => {
                    lock(&ACCEPTED).extend_from_slice(&data);
                    None
                }
                Err(e) => Some(e),
            }
        } else {
            let sent = tx.borrow_mut().send(&data);
            match sent {
                Ok(fut) => {
                    lock(&ACCEPTED).extend_from_slice(&data);
                    fut.await.err()
                }
                Err(e) => Some(e),
            }
        };
        if let Some(e) = err {
            record_refusal(e);
            break;
        }
    }
    WRITERS_DONE.fetch_add(1, Ordering::SeqCst);
}

/// `MODE_WAITING`: fill the send pool with bounded sends in one poll (no
/// completion runs in between), so that the next one waits; leave it and a
/// larger one behind it waiting, and hand both to a task that awaits them.
async fn leave_bounded_sends_waiting(tx: Rc<RefCell<ringline::SendHalf>>) {
    let mut n: u8 = 0;
    let mut waiting = Vec::new();
    loop {
        n = n.wrapping_add(1) % 200;
        let data = leaked(n, FILL_LEN);
        let mut fut = tx.borrow_mut().send_admitted(data);
        match PollOnce(&mut fut).await {
            Poll::Ready(Ok(sent)) => {
                lock(&ACCEPTED).extend_from_slice(data);
                drop(sent);
            }
            Poll::Ready(Err(e)) => panic!("a fill send was refused: {e}"),
            Poll::Pending => {
                waiting.push((data, fut));
                break;
            }
        }
        assert!(n < 199, "the send pool never filled");
    }
    let big = leaked(201, BIG_LEN);
    let mut fut = tx.borrow_mut().send_admitted(big);
    match PollOnce(&mut fut).await {
        Poll::Pending => waiting.push((big, fut)),
        Poll::Ready(r) => panic!("the large send did not wait: {:?}", r.map(|_| ())),
    }
    await_waiting_sends(tx, waiting);
}

/// Hands the bounded sends left waiting to a task that awaits each and
/// records what it resolved to in `WAITING_OUTCOMES`.
fn await_waiting_sends<F>(tx: Rc<RefCell<ringline::SendHalf>>, waiting: Vec<(&'static [u8], F)>)
where
    F: Future<Output = std::io::Result<ringline::SendCompletion>> + Unpin + 'static,
{
    WAITING_AT_RETURN.store(waiting.len(), Ordering::SeqCst);
    ringline::spawn(async move {
        // The tickets are admitted in order, so their bytes are accepted
        // in this order.
        for (data, fut) in waiting {
            let outcome = match fut.await {
                Ok(sent) => {
                    lock(&ACCEPTED).extend_from_slice(data);
                    match sent.await {
                        Ok(n) if n as usize == data.len() => "Ok".to_string(),
                        Ok(n) => format!("in flight: {n} of {} bytes", data.len()),
                        Err(e) => format!("in flight: {:?}", e.kind()),
                    }
                }
                Err(e) => format!("{:?}", e.kind()),
            };
            lock(&WAITING_OUTCOMES).push(outcome);
        }
        drop(tx);
        WRITERS_DONE.fetch_add(1, Ordering::SeqCst);
    })
    .expect("spawn the waiter");
}

/// `MODE_WAITING_OTHER`, the filler connection: loop on `send_admitted` to a
/// peer that does not read, until the peer closes. Once the socket stops
/// taking bytes the pool fills, and this writer's next send waits at the
/// head of the admission FIFO.
async fn filler_writer(tx: ringline::SendHalf) {
    let mut tx = tx;
    let data = [7u8; FILL_LEN];
    loop {
        *lock(&FILLER_WAITING_SINCE) = Some(Instant::now());
        // Resolves once admitted; the completion is dropped, so the sends
        // queue on the connection and hold their slots until the socket
        // takes them.
        let r = tx.send_admitted(&data).await;
        *lock(&FILLER_WAITING_SINCE) = None;
        if r.is_err() {
            break;
        }
    }
    FILLER_DONE.store(true, Ordering::SeqCst);
}

/// `MODE_WAITING_OTHER`, the connection under test: make one bounded send,
/// which waits behind the filler's, and hand it to a task that awaits it.
async fn leave_a_send_waiting_behind_another(tx: Rc<RefCell<ringline::SendHalf>>) {
    let data = leaked(9, FILL_LEN);
    let mut fut = tx.borrow_mut().send_admitted(data);
    match PollOnce(&mut fut).await {
        Poll::Pending => {}
        Poll::Ready(r) => panic!("the send did not wait: {:?}", r.map(|_| ())),
    }
    await_waiting_sends(tx, vec![(data, fut)]);
}

struct TaskReturn;

impl AsyncEventHandler for TaskReturn {
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            // The request: read, so this end has no unread input at the
            // return.
            // The first byte names the connection: `F` for the filler.
            let mut filler = false;
            let read = conn
                .with_data(|d| {
                    filler = d.first() == Some(&b'F');
                    ParseResult::Consumed(d.len())
                })
                .await;
            if read == 0 {
                return;
            }
            let (tx, _rx) = conn.split();
            if filler {
                // The filler connection: its task stays while its writer
                // runs, so only the connection under test returns.
                filler_writer(tx).await;
                return;
            }
            let tx = Rc::new(RefCell::new(tx));
            match MODE.load(Ordering::SeqCst) {
                MODE_WAITING => leave_bounded_sends_waiting(tx).await,
                MODE_WAITING_OTHER => leave_a_send_waiting_behind_another(tx).await,
                mode => {
                    ringline::spawn(looping_writer(tx, mode == MODE_BACKPRESSURED))
                        .expect("spawn writer");
                    // Let the writer get going.
                    ringline::sleep(Duration::from_millis(200)).await;
                }
            }
            *lock(&RETURNED_AT) = Some(Instant::now());
            // Return: the writer holds the only `SendHalf` left.
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        TaskReturn
    }
}

type Workers = Vec<std::thread::JoinHandle<Result<(), ringline::Error>>>;

struct Tls {
    server: ringline::TlsConfig,
    client: Arc<rustls::ClientConfig>,
}

fn tls_configs() -> Tls {
    use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let der = CertificateDer::from(cert.cert);
    let key = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    let server = ringline::TlsConfig::builder()
        .cert(vec![der.clone()], key.into())
        .build()
        .expect("tls config");
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der).unwrap();
    let client = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Tls {
        server,
        client: Arc::new(client),
    }
}

/// Sends the request and reads until the server's end. Returns the bytes
/// read and when the end was seen. On TLS, the end is the TCP FIN, with or
/// without a close_notify before it.
fn exchange(addr: SocketAddr, tls: Option<&Arc<rustls::ClientConfig>>) -> (Vec<u8>, Instant) {
    let mut sock = TcpStream::connect(addr).expect("connect");
    sock.set_read_timeout(Some(WRITER_LIMIT * 3)).unwrap();
    let mut buf = vec![0u8; 65536];
    let mut got = Vec::new();
    match tls {
        None => {
            sock.write_all(b"x").unwrap();
            loop {
                match sock.read(&mut buf) {
                    Ok(0) => break,
                    Ok(k) => got.extend_from_slice(&buf[..k]),
                    Err(e) => panic!("plaintext read after {} bytes: {e}", got.len()),
                }
            }
        }
        Some(cc) => {
            let mut conn =
                rustls::ClientConnection::new(cc.clone(), "localhost".try_into().unwrap()).unwrap();
            let mut s = rustls::Stream::new(&mut conn, &mut sock);
            s.write_all(b"x").unwrap();
            loop {
                match s.read(&mut buf) {
                    Ok(0) => break,
                    Ok(k) => got.extend_from_slice(&buf[..k]),
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                    Err(e) => panic!("TLS read after {} bytes: {e}", got.len()),
                }
            }
        }
    }
    (got, Instant::now())
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + WRITER_LIMIT * 3;
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn case(mode: u8, tls: bool) {
    let _serial = lock(&SERIAL);
    MODE.store(mode, Ordering::SeqCst);
    WRITERS_DONE.store(0, Ordering::SeqCst);
    let configs = tls.then(tls_configs);
    let mut b = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        // Small rings: a busy host can refuse the default ring's memory.
        .sq_entries(64)
        .cq_entries(1024)
        .max_connections(4)
        .tick_timeout_us(0);
    let waiting_mode = mode == MODE_WAITING || mode == MODE_WAITING_OTHER;
    if waiting_mode {
        b = b.send_pool(POOL_SLOTS, SLOT_SIZE);
    }
    if let Some(c) = &configs {
        b = b.tls(c.server.clone());
    }
    let (runtime, handles): (_, Workers) = RinglineBuilder::new(b.build().expect("valid config"))
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<TaskReturn>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");
    for run in 0..RUNS {
        *lock(&RETURNED_AT) = None;
        *lock(&WRITER_REFUSED_AT) = None;
        *lock(&WRITER_ERROR) = None;
        WAITING_AT_RETURN.store(0, Ordering::SeqCst);
        lock(&WAITING_OUTCOMES).clear();
        lock(&ACCEPTED).clear();
        *lock(&FILLER_WAITING_SINCE) = None;
        FILLER_DONE.store(false, Ordering::SeqCst);
        // `MODE_WAITING_OTHER`: a connection whose peer does not read, and
        // whose writer waits for capacity at the head of the FIFO.
        let filler = (mode == MODE_WAITING_OTHER).then(|| {
            let mut f = TcpStream::connect(addr).expect("connect the filler");
            f.write_all(b"F").unwrap();
            wait_until("the filler to fill the pool", || {
                lock(&FILLER_WAITING_SINCE).is_some_and(|t| t.elapsed() >= FILLER_STALLED)
            });
            f
        });
        let (got, end) = exchange(addr, configs.as_ref().map(|c| &c.client));
        wait_until("the writer to end", || {
            WRITERS_DONE.load(Ordering::SeqCst) == run + 1
        });
        let returned = lock(&RETURNED_AT).expect("the task returned");
        let error = lock(&WRITER_ERROR).clone();
        eprintln!(
            "run {run}: the peer saw the end {:?} after the return; writer: {error:?}",
            end.saturating_duration_since(returned)
        );
        if let Some(f) = filler {
            drop(f);
            wait_until("the filler's writer to end", || {
                FILLER_DONE.load(Ordering::SeqCst)
            });
        }
        if waiting_mode {
            let outcomes = lock(&WAITING_OUTCOMES).clone();
            eprintln!("run {run}: the waiting sends resolved to {outcomes:?}");
            let expected = if mode == MODE_WAITING { 2 } else { 1 };
            assert_eq!(
                WAITING_AT_RETURN.load(Ordering::SeqCst),
                expected,
                "run {run}: bounded sends waiting at the return"
            );
            assert_eq!(outcomes.len(), expected, "run {run}: {outcomes:?}");
            // `ConnectionAborted` leaves nothing in `ACCEPTED`, so the
            // comparison of the peer's bytes below shows it got none of
            // such a send, and all of each `Ok` one.
            for o in &outcomes {
                assert!(
                    o == "Ok" || o == "ConnectionAborted",
                    "run {run}: a bounded send waiting at the return resolved to {o} \
                     ({outcomes:?})"
                );
            }
        } else {
            let refused = *lock(&WRITER_REFUSED_AT);
            let refused = refused.unwrap_or_else(|| {
                panic!(
                    "run {run}: the writer was still accepted {WRITER_LIMIT:?} after it \
                     started; the peer saw the end {:?} after the return",
                    end.saturating_duration_since(returned)
                )
            });
            assert!(
                refused.saturating_duration_since(returned) < PROMPT,
                "run {run}: the writer was refused {:?} after the return ({error:?})",
                refused.saturating_duration_since(returned)
            );
        }
        assert!(
            end.saturating_duration_since(returned) < PROMPT,
            "run {run}: the peer saw the end {:?} after the return",
            end.saturating_duration_since(returned)
        );
        let accepted = lock(&ACCEPTED).clone();
        assert_eq!(
            got.len(),
            accepted.len(),
            "run {run}: the peer got {} bytes; the sends accepted had {}",
            got.len(),
            accepted.len()
        );
        assert!(
            got == accepted,
            "run {run}: the peer's bytes differ from the sends accepted, in order"
        );
    }
    runtime.shutdown();
    for h in handles {
        h.join().expect("worker panicked").expect("worker failed");
    }
}

#[test]
fn task_return_refuses_a_looping_send_writer_plaintext() {
    case(MODE_SEND, false);
}

#[test]
fn task_return_refuses_a_looping_send_writer_tls() {
    case(MODE_SEND, true);
}

#[test]
fn task_return_refuses_a_looping_backpressured_writer_plaintext() {
    case(MODE_BACKPRESSURED, false);
}

#[test]
fn task_return_refuses_a_looping_backpressured_writer_tls() {
    case(MODE_BACKPRESSURED, true);
}

#[test]
fn bounded_sends_waiting_at_the_return_are_sent_or_aborted_whole() {
    case(MODE_WAITING, false);
}

#[test]
fn a_bounded_send_waiting_behind_another_connection_does_not_hold_the_close() {
    case(MODE_WAITING_OTHER, false);
}
