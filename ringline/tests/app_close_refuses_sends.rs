//! A close the application asks for (`SendHalf::close`) takes effect while
//! another task keeps sending on the connection (RINGLINE-223, the port of
//! RINGLINE-212's fault B to `main`).
//!
//! The connection task splits the connection and shares its `SendHalf` with
//! a writer task through `Rc<RefCell<_>>`. The writer loops on awaited
//! sends. After a pause the connection task closes the connection, with one
//! send outstanding (the writer's) or two (a send the connection task
//! queued behind it without awaiting). The writer must be refused, the peer
//! must see the end promptly, and the peer must receive exactly the bytes
//! of every send accepted before the close, in order.
//!
//! Before the fix, on io_uring, each send's completion woke the writer,
//! whose next send was accepted before the queue drained, so the close
//! waited for as long as the writer went on.

#![allow(clippy::manual_async_fn)]

use std::cell::RefCell;
use std::future::Future;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, Connection, ParseResult, RinglineBuilder};

/// The tests share the handler's statics, so they run one at a time under
/// `cargo test` (nextest runs each in a process of its own).
static SERIAL: Mutex<()> = Mutex::new(());

/// Whether the connection task queues a send of its own just before the
/// close, so that two sends are outstanding at it.
static TWO_SENDS: AtomicBool = AtomicBool::new(false);
/// When the connection task closed.
static CLOSED_AT: Mutex<Option<Instant>> = Mutex::new(None);
/// When the writer's send was refused or failed; `None` while it runs, or
/// if it gave up after `WRITER_LIMIT` still being accepted.
static WRITER_REFUSED_AT: Mutex<Option<Instant>> = Mutex::new(None);
/// What refused it.
static WRITER_ERROR: Mutex<Option<String>> = Mutex::new(None);
/// Writers that have ended, whatever the reason.
static WRITERS_DONE: AtomicUsize = AtomicUsize::new(0);
/// The bytes of every send the connection accepted, in the order accepted.
static ACCEPTED: Mutex<Vec<u8>> = Mutex::new(Vec::new());

/// The writer's send length.
const WRITE_LEN: usize = 1024;
/// The length of the send the connection task queues before the close.
const QUEUED_LEN: usize = 50_000;
/// The writer gives up after this long, still accepted.
const WRITER_LIMIT: Duration = Duration::from_secs(4);
/// How soon after the close the writer must be refused and the peer see
/// the end. Below `WRITER_LIMIT`, so a connection the writer keeps open
/// fails.
const PROMPT: Duration = Duration::from_secs(2);
const RUNS: usize = 5;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Send `data` on `tx`, recording its bytes when it is accepted.
fn send(
    tx: &RefCell<ringline::SendHalf>,
    data: &[u8],
) -> std::io::Result<ringline::SendCompletion> {
    let sent = tx.borrow_mut().send(data)?;
    lock(&ACCEPTED).extend_from_slice(data);
    Ok(sent)
}

struct AppClose;

impl AsyncEventHandler for AppClose {
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            // The request.
            if conn.with_data(|d| ParseResult::Consumed(d.len())).await == 0 {
                return;
            }
            let two = TWO_SENDS.load(Ordering::SeqCst);
            let (tx, _rx) = conn.split();
            let tx = Rc::new(RefCell::new(tx));
            let writer_tx = tx.clone();
            ringline::spawn(async move {
                let start = Instant::now();
                // Each send's bytes differ from the last's, so a send out
                // of order shows in the peer's stream.
                let mut n: u8 = 0;
                loop {
                    if start.elapsed() > WRITER_LIMIT {
                        break;
                    }
                    n = n.wrapping_add(1) % 200;
                    let err = match send(&writer_tx, &[n; WRITE_LEN]) {
                        Ok(fut) => fut.await.err(),
                        Err(e) => Some(e),
                    };
                    if let Some(e) = err {
                        *lock(&WRITER_REFUSED_AT) = Some(Instant::now());
                        *lock(&WRITER_ERROR) = Some(e.to_string());
                        break;
                    }
                }
                WRITERS_DONE.fetch_add(1, Ordering::SeqCst);
            })
            .expect("spawn writer");
            // Let the writer get going.
            ringline::sleep(Duration::from_millis(if two { 300 } else { 100 })).await;
            if two {
                // Queued behind the writer's send in flight, not awaited.
                drop(send(&tx, &[250u8; QUEUED_LEN]).expect("the send before the close"));
            }
            *lock(&CLOSED_AT) = Some(Instant::now());
            tx.borrow_mut().close();
            // Stay alive, so that nothing but `close()` ends the connection.
            ringline::sleep(WRITER_LIMIT + Duration::from_secs(1)).await;
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        AppClose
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

fn case(two_sends: bool, tls: bool) {
    let _serial = lock(&SERIAL);
    TWO_SENDS.store(two_sends, Ordering::SeqCst);
    WRITERS_DONE.store(0, Ordering::SeqCst);
    let configs = tls.then(tls_configs);
    let mut b = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        // Small rings: a busy host can refuse the default ring's memory.
        .sq_entries(64)
        .cq_entries(1024)
        .max_connections(4);
    if let Some(c) = &configs {
        b = b.tls(c.server.clone());
    }
    let (runtime, handles): (_, Workers) = RinglineBuilder::new(b.build().expect("valid config"))
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<AppClose>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");
    for run in 0..RUNS {
        *lock(&CLOSED_AT) = None;
        *lock(&WRITER_REFUSED_AT) = None;
        *lock(&WRITER_ERROR) = None;
        lock(&ACCEPTED).clear();
        let (got, end) = exchange(addr, configs.as_ref().map(|c| &c.client));
        wait_until("the writer to end", || {
            WRITERS_DONE.load(Ordering::SeqCst) == run + 1
        });
        let closed = lock(&CLOSED_AT).expect("the task closed");
        let refused = *lock(&WRITER_REFUSED_AT);
        let refused = refused.unwrap_or_else(|| {
            panic!(
                "run {run}: the writer was still accepted {WRITER_LIMIT:?} after it started; \
                 the peer saw the end {:?} after the close",
                end.saturating_duration_since(closed)
            )
        });
        let error = lock(&WRITER_ERROR).clone();
        assert!(
            refused.saturating_duration_since(closed) < PROMPT,
            "run {run}: the writer was refused {:?} after the close ({error:?})",
            refused.saturating_duration_since(closed)
        );
        assert!(
            end.saturating_duration_since(closed) < PROMPT,
            "run {run}: the peer saw the end {:?} after the close",
            end.saturating_duration_since(closed)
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
fn close_with_one_send_outstanding_refuses_a_looping_writer_plaintext() {
    case(false, false);
}

#[test]
fn close_with_one_send_outstanding_refuses_a_looping_writer_tls() {
    case(false, true);
}

#[test]
fn close_with_two_sends_outstanding_refuses_a_looping_writer_plaintext() {
    case(true, false);
}

#[test]
fn close_with_two_sends_outstanding_refuses_a_looping_writer_tls() {
    case(true, true);
}
