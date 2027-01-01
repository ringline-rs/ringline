//! A close the application asks for (`ConnCtx::close()`, or the connection
//! task returning or panicking) is committed as soon as nothing is
//! outstanding: a task that loops on awaited sends is refused, and the peer
//! sees the end promptly, plaintext and TLS. A send made after `close()` in
//! the same poll, with nothing queued before it, is refused (io_uring; mio
//! accepts and delivers it).
//!
//! With two sends outstanding at the close (a `send_nowait` queued behind
//! the writer's send), the same holds, with `keep_open_after_peer_fin` off
//! and on: every byte a send accepted before the close reaches the peer, and
//! the writer is refused after it (RINGLINE-212, fault B). Each completion
//! used to wake the writer, whose next send was accepted and queued before
//! the queue drained, so the last outstanding send never ended.
//!
//! The deferral that lets a task reply after the peer's end of stream
//! (#371) is for a close the peer or the runtime asked for, and must not
//! apply to the application's close: each awaited send's completion would
//! defer the Close again, the writer would be polled first and send once
//! more, and the connection would stay open for as long as the writer went
//! on.

#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, Config, ConfigBuilder, ConnCtx, ParseResult, RinglineBuilder};

/// The tests share the handler's statics, so they run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

const MODE_CLOSE_WRITER: u8 = 0;
const MODE_RETURN_WRITER: u8 = 1;
const MODE_CLOSE_SEND: u8 = 2;
const MODE_PANIC_WRITER: u8 = 3;
/// As `MODE_CLOSE_WRITER`, with a `send_nowait` queued just before the
/// close, at 0.3 s, so two sends are outstanding.
const MODE_CLOSE_TWO_SENDS: u8 = 4;

static MODE: AtomicU8 = AtomicU8::new(0);
/// When the connection task closed, returned or panicked.
static CLOSED_AT: Mutex<Option<Instant>> = Mutex::new(None);
/// When the writer's send was refused or failed; `None` while it runs, or
/// if it gave up after `WRITER_LIMIT` still being accepted.
static WRITER_REFUSED_AT: Mutex<Option<Instant>> = Mutex::new(None);
/// Writers that have ended, whatever the reason.
static WRITERS_DONE: AtomicUsize = AtomicUsize::new(0);
/// `close_send`: sends after `close()` that were accepted.
static ACCEPTED_AFTER_CLOSE: AtomicUsize = AtomicUsize::new(0);
static CLOSE_SENDS: AtomicUsize = AtomicUsize::new(0);
/// Bytes of the sends the connection accepted (the writer's and the
/// `send_nowait`); all of them must reach the peer.
static ACCEPTED_BYTES: AtomicUsize = AtomicUsize::new(0);
/// `MODE_CLOSE_TWO_SENDS`: the queued send's length.
const QUEUED_LEN: usize = 50_000;

const WRITER_LIMIT: Duration = Duration::from_secs(4);
/// How soon after the close the writer must be refused and the peer see
/// the end. Below `WRITER_LIMIT`, so a connection the writer keeps open
/// fails.
const PROMPT: Duration = Duration::from_secs(2);
const RUNS: usize = 5;

struct AppClose;

impl AsyncEventHandler for AppClose {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async move {
            // The request.
            conn.with_data(|d| ParseResult::Consumed(d.len())).await;
            let mode = MODE.load(Ordering::SeqCst);
            if mode == MODE_CLOSE_SEND {
                conn.close();
                if conn.send_nowait(b"after close").is_ok() {
                    ACCEPTED_AFTER_CLOSE.fetch_add(1, Ordering::SeqCst);
                }
                CLOSE_SENDS.fetch_add(1, Ordering::SeqCst);
                return;
            }
            ringline::spawn(async move {
                let start = Instant::now();
                loop {
                    if start.elapsed() > WRITER_LIMIT {
                        break;
                    }
                    let refused = match conn.send(&[7u8; 1024]) {
                        Ok(fut) => {
                            ACCEPTED_BYTES.fetch_add(1024, Ordering::SeqCst);
                            fut.await.is_err()
                        }
                        Err(_) => true,
                    };
                    if refused {
                        *WRITER_REFUSED_AT.lock().unwrap_or_else(|e| e.into_inner()) =
                            Some(Instant::now());
                        break;
                    }
                }
                WRITERS_DONE.fetch_add(1, Ordering::SeqCst);
            })
            .expect("spawn writer");
            // Let the writer get going.
            let pause = if mode == MODE_CLOSE_TWO_SENDS {
                300
            } else {
                100
            };
            ringline::sleep(Duration::from_millis(pause)).await;
            if mode == MODE_CLOSE_TWO_SENDS {
                // Queued behind the writer's send in flight.
                conn.send_nowait(&[9u8; QUEUED_LEN])
                    .expect("the send before the close is accepted");
                ACCEPTED_BYTES.fetch_add(QUEUED_LEN, Ordering::SeqCst);
            }
            *CLOSED_AT.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
            if mode == MODE_CLOSE_WRITER || mode == MODE_CLOSE_TWO_SENDS {
                conn.close();
                // Stay alive, so the close is `close()`'s and not the
                // task's return.
                ringline::sleep(WRITER_LIMIT + Duration::from_secs(1)).await;
            }
            if mode == MODE_PANIC_WRITER {
                panic!("app_close_commits: the connection task panics on purpose");
            }
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        AppClose
    }
}

type Workers = Vec<std::thread::JoinHandle<Result<(), ringline::Error>>>;

fn launch(config: Config) -> (ringline::ShutdownHandle, Workers, SocketAddr) {
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<AppClose>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");
    (runtime, handles, addr)
}

fn stop(runtime: ringline::ShutdownHandle, handles: Workers) {
    runtime.shutdown();
    for h in handles {
        h.join().expect("worker panicked").expect("worker failed");
    }
}

fn builder() -> ConfigBuilder {
    ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .max_connections(4)
}

/// With `keep_open_after_peer_fin` set to `keep_open`.
fn builder_with(keep_open: bool) -> ConfigBuilder {
    builder().keep_open_after_peer_fin(keep_open)
}

struct Tls {
    server: Arc<rustls::ServerConfig>,
    client: Arc<rustls::ClientConfig>,
}

fn tls_configs() -> Tls {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    let cert = rustls::pki_types::CertificateDer::from(cert.cert);
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let server = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())
        .unwrap();
    let client = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Tls {
        server: Arc::new(server),
        client: Arc::new(client),
    }
}

/// Sends the request and reads until the server's end. Returns the bytes
/// read and when the end was seen. On TLS, the end is the TCP FIN, with or
/// without a close_notify before it.
fn exchange(addr: SocketAddr, tls: Option<&Arc<rustls::ClientConfig>>) -> (usize, Instant) {
    let mut sock = TcpStream::connect(addr).expect("connect");
    sock.set_read_timeout(Some(WRITER_LIMIT * 3)).unwrap();
    let mut buf = vec![0u8; 65536];
    let mut n = 0;
    match tls {
        None => {
            sock.write_all(b"x").unwrap();
            loop {
                match sock.read(&mut buf) {
                    Ok(0) => break,
                    Ok(k) => n += k,
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => break,
                    Err(e) => panic!("plaintext read: {e}"),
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
                    Ok(k) => n += k,
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
                        ) =>
                    {
                        break;
                    }
                    Err(e) => panic!("TLS read: {e}"),
                }
            }
        }
    }
    (n, Instant::now())
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + WRITER_LIMIT * 3;
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Reads a slot without holding its lock across an assertion, and without
/// failing on a lock another test's panic poisoned.
fn slot(m: &Mutex<Option<Instant>>) -> Option<Instant> {
    *m.lock().unwrap_or_else(|e| e.into_inner())
}

fn writer_case(mode: u8, tls: bool) {
    writer_case_with(mode, tls, false);
}

fn writer_case_with(mode: u8, tls: bool, keep_open: bool) {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    MODE.store(mode, Ordering::SeqCst);
    WRITERS_DONE.store(0, Ordering::SeqCst);
    let configs = tls.then(tls_configs);
    let mut b = builder_with(keep_open);
    if let Some(c) = &configs {
        b = b.tls(ringline::TlsConfig::new(c.server.clone()));
    }
    let (runtime, handles, addr) = launch(b.build().expect("valid config"));
    for run in 0..RUNS {
        *CLOSED_AT.lock().unwrap_or_else(|e| e.into_inner()) = None;
        *WRITER_REFUSED_AT.lock().unwrap_or_else(|e| e.into_inner()) = None;
        ACCEPTED_BYTES.store(0, Ordering::SeqCst);
        let (n, end) = exchange(addr, configs.as_ref().map(|c| &c.client));
        wait_until("the writer to end", || {
            WRITERS_DONE.load(Ordering::SeqCst) == run + 1
        });
        assert_eq!(
            n,
            ACCEPTED_BYTES.load(Ordering::SeqCst),
            "run {run}: the peer got {n} bytes; the sends accepted had more"
        );
        let closed = slot(&CLOSED_AT).expect("the task closed");
        let refused = slot(&WRITER_REFUSED_AT)
            .unwrap_or_else(|| panic!("run {run}: the writer was still accepted after the close"));
        assert!(
            refused.saturating_duration_since(closed) < PROMPT,
            "run {run}: the writer was refused {:?} after the close",
            refused.saturating_duration_since(closed)
        );
        assert!(
            end.saturating_duration_since(closed) < PROMPT,
            "run {run}: the peer saw the end {:?} after the close",
            end.saturating_duration_since(closed)
        );
    }
    stop(runtime, handles);
}

#[cfg(has_io_uring)]
fn close_send_case(tls: bool) {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    MODE.store(MODE_CLOSE_SEND, Ordering::SeqCst);
    ACCEPTED_AFTER_CLOSE.store(0, Ordering::SeqCst);
    CLOSE_SENDS.store(0, Ordering::SeqCst);
    let configs = tls.then(tls_configs);
    let mut b = builder();
    if let Some(c) = &configs {
        b = b.tls(ringline::TlsConfig::new(c.server.clone()));
    }
    let (runtime, handles, addr) = launch(b.build().expect("valid config"));
    for run in 0..RUNS {
        let (n, _) = exchange(addr, configs.as_ref().map(|c| &c.client));
        wait_until("the task to send", || {
            CLOSE_SENDS.load(Ordering::SeqCst) == run + 1
        });
        assert_eq!(
            n, 0,
            "run {run}: a send made after close() reached the peer"
        );
    }
    assert_eq!(
        ACCEPTED_AFTER_CLOSE.load(Ordering::SeqCst),
        0,
        "a send made after close() in the same poll was accepted"
    );
    stop(runtime, handles);
}

#[test]
fn close_refuses_a_looping_writer_plaintext() {
    writer_case(MODE_CLOSE_WRITER, false);
}

#[test]
fn close_refuses_a_looping_writer_tls() {
    writer_case(MODE_CLOSE_WRITER, true);
}

#[test]
fn task_return_refuses_a_looping_writer_plaintext() {
    writer_case(MODE_RETURN_WRITER, false);
}

#[test]
fn task_return_refuses_a_looping_writer_tls() {
    writer_case(MODE_RETURN_WRITER, true);
}

#[test]
fn task_panic_refuses_a_looping_writer_plaintext() {
    writer_case(MODE_PANIC_WRITER, false);
}

#[test]
fn task_panic_refuses_a_looping_writer_tls() {
    writer_case(MODE_PANIC_WRITER, true);
}

#[test]
fn close_with_two_sends_outstanding_refuses_a_looping_writer_plaintext() {
    writer_case_with(MODE_CLOSE_TWO_SENDS, false, false);
}

#[test]
fn close_with_two_sends_outstanding_refuses_a_looping_writer_tls() {
    writer_case_with(MODE_CLOSE_TWO_SENDS, true, false);
}

#[test]
fn close_with_two_sends_outstanding_refuses_a_looping_writer_plaintext_keep_open() {
    writer_case_with(MODE_CLOSE_TWO_SENDS, false, true);
}

#[test]
fn close_with_two_sends_outstanding_refuses_a_looping_writer_tls_keep_open() {
    writer_case_with(MODE_CLOSE_TWO_SENDS, true, true);
}

#[test]
fn close_refuses_a_looping_writer_plaintext_keep_open() {
    writer_case_with(MODE_CLOSE_WRITER, false, true);
}

#[test]
fn close_refuses_a_looping_writer_tls_keep_open() {
    writer_case_with(MODE_CLOSE_WRITER, true, true);
}

// mio accepts a send made after `close()` and delivers it before the
// end.
#[cfg(has_io_uring)]
#[test]
fn a_send_after_close_in_the_same_poll_is_refused_plaintext() {
    close_send_case(false);
}

// mio accepts a send made after `close()` and delivers it before the
// end.
#[cfg(has_io_uring)]
#[test]
fn a_send_after_close_in_the_same_poll_is_refused_tls() {
    close_send_case(true);
}
