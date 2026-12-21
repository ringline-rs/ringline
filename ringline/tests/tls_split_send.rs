#![allow(clippy::manual_async_fn)]
//! A TLS bounded send larger than the send pool is admitted in pieces sized
//! by the ciphertext bound (RINGLINE-72): the peer decrypts the whole message
//! in order. A `close()` while such a send is between pieces sends no
//! close_notify after the prefix already queued, so the peer reads the
//! message as truncated.
//!
//! Both backends. The pool is 64 slots of 16448 bytes (one whole record a
//! slot); a 2 MiB message costs about 130 slots, and a piece at most 4.

mod common;

use std::future::Future;
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, Connection, ParseResult, RinglineBuilder};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

const SLOT: u32 = 16448;
const SLOTS: u16 = 64;
const LEN: usize = 2 * 1024 * 1024;

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

async fn go(conn: &mut Connection) -> bool {
    conn.with_data(|d| ParseResult::Consumed(d.len())).await != 0
}

static WHOLE: Mutex<Option<std::io::Result<u32>>> = Mutex::new(None);

struct Whole;

impl AsyncEventHandler for Whole {
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            if !go(&mut conn).await {
                return;
            }
            let data = pattern(LEN);
            let result = conn.send_backpressured(&data).await;
            *WHOLE.lock().unwrap() = Some(result);
            conn.close();
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        Whole
    }
}

/// Whether the send was between pieces when `close()` was called.
static CLOSED: Mutex<Option<bool>> = Mutex::new(None);

struct CloseBetween;

impl AsyncEventHandler for CloseBetween {
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            if !go(&mut conn).await {
                return;
            }
            let data = pattern(LEN);
            let mut split = pin!(conn.send_backpressured(&data));
            // The first poll admits pieces until the pool is full.
            let pending =
                std::future::poll_fn(|cx| Poll::Ready(split.as_mut().poll(cx).is_pending())).await;
            *CLOSED.lock().unwrap() = Some(pending);
            conn.close();
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        CloseBetween
    }
}

fn generate_self_signed() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let key = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    (vec![CertificateDer::from(cert.cert)], key.into())
}

/// Launch `H` with TLS, send the go byte, and read until the stream ends.
/// Returns the plaintext read and the result of the read that ended it.
fn run<H: AsyncEventHandler>() -> (Vec<u8>, std::io::Result<usize>) {
    run_after::<H>(|| ())
}

/// As [`run`], calling `before_read` after the go byte is sent and before
/// the first read.
fn run_after<H: AsyncEventHandler>(
    before_read: impl FnOnce(),
) -> (Vec<u8>, std::io::Result<usize>) {
    let (certs, key) = generate_self_signed();
    let server_tls = ringline::TlsConfig::builder()
        .cert(certs.clone(), key)
        .build()
        .unwrap();
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(256)
        .max_connections(16)
        .send_pool(SLOTS, SLOT)
        .tls(server_tls)
        .build()
        .expect("valid config");
    let (shutdown, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<H>()
        .expect("launch failed");
    let addr = shutdown.bound_addr().expect("bound_addr").to_string();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certs[0].clone()).unwrap();
    let client_config = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let server_name: ServerName<'_> = "localhost".try_into().unwrap();
    let mut tls = rustls::ClientConnection::new(client_config, server_name).unwrap();
    let mut tcp = TcpStream::connect(&addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut stream = rustls::Stream::new(&mut tls, &mut tcp);
    stream.write_all(b"g").unwrap();
    stream.flush().unwrap();
    before_read();
    let mut got = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    let end = loop {
        match stream.read(&mut buf) {
            Ok(0) => break Ok(0),
            Ok(n) => got.extend_from_slice(&buf[..n]),
            Err(e) => break Err(e),
        }
    };
    shutdown.shutdown();
    common::join_workers(&shutdown, handles);
    (got, end)
}

#[test]
fn a_tls_send_larger_than_the_pool_arrives_whole() {
    let (got, end) = run::<Whole>();
    let result = WHOLE.lock().unwrap().take().expect("handler ran");
    assert_eq!(result.expect("split TLS send") as usize, LEN);
    assert!(got == pattern(LEN), "got {} bytes in order", got.len());
    assert_eq!(end.expect("close_notify"), 0, "a clean close after it");
}

#[test]
fn close_between_pieces_of_a_tls_send_sends_no_close_notify() {
    let (got, end) = run::<CloseBetween>();
    assert_eq!(
        CLOSED.lock().unwrap().take(),
        Some(true),
        "the send was between pieces"
    );
    assert!(
        !got.is_empty() && got.len() < LEN && got == pattern(LEN)[..got.len()],
        "a prefix of the message: {} bytes",
        got.len()
    );
    assert_eq!(
        end.expect_err("no close_notify after the prefix").kind(),
        ErrorKind::UnexpectedEof
    );
}

/// Whether the split send was pending when `DropConnBetween` dropped the
/// connection.
static DROPPED_CONN: Mutex<Option<bool>> = Mutex::new(None);

struct DropConnBetween;

impl AsyncEventHandler for DropConnBetween {
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            if !go(&mut conn).await {
                return;
            }
            let data = pattern(LEN);
            let mut split = pin!(conn.send_backpressured(&data));
            let pending =
                std::future::poll_fn(|cx| Poll::Ready(split.as_mut().poll(cx).is_pending())).await;
            *DROPPED_CONN.lock().unwrap() = Some(pending);
            drop(conn);
            ringline::sleep(Duration::from_millis(50)).await;
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        DropConnBetween
    }
}

/// Dropping the last half between pieces closes the connection through
/// `release_half`; that close shuts the write half first, as `close` does, so
/// the peer reads a truncated message and no close_notify.
#[test]
fn dropping_the_connection_between_pieces_sends_no_close_notify() {
    let (got, end) = run::<DropConnBetween>();
    assert_eq!(DROPPED_CONN.lock().unwrap().take(), Some(true));
    assert!(got.len() < LEN, "a prefix: {}", got.len());
    assert_eq!(
        end.expect_err("no close_notify after the prefix").kind(),
        ErrorKind::UnexpectedEof
    );
}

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
                let pending =
                    std::future::poll_fn(|cx| Poll::Ready(split.as_mut().poll(cx).is_pending()))
                        .await;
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
/// reads a prefix and no close_notify.
fn check_end_between<const PANIC: bool, const OWNED: bool>() {
    let seen = TaskEnds::<PANIC, OWNED>::seen();
    let mut result = None;
    let (got, end) = run_after::<TaskEnds<PANIC, OWNED>>(|| {
        // Do not read until the send has resolved, or 2 s have passed since the
        // connection's task ended. On macOS the socket takes more bytes about
        // 3.6 s after the task ends while the peer is not reading; the waiting
        // piece is then admitted and refused with the same error, so a longer
        // limit would pass without the task's end failing the send.
        seen.wait_for_end();
        let deadline = Instant::now() + Duration::from_secs(2);
        while result.is_none() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
            result = seen.result.lock().unwrap().clone();
        }
    });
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
    assert_eq!(
        end.expect_err("no close_notify after the prefix").kind(),
        ErrorKind::UnexpectedEof
    );
}

/// The connection's task returns; the writer holds the `SendHalf`.
#[test]
fn a_split_tls_send_waiting_when_the_connection_task_returns_fails() {
    check_end_between::<false, false>();
}

/// The connection's task panics; the writer holds the `SendHalf`.
#[test]
fn a_split_tls_send_waiting_when_the_connection_task_panics_fails() {
    check_end_between::<true, false>();
}

/// The connection's task drops both halves as it returns, which requests the
/// close before the driver sees the task end.
#[test]
fn a_split_tls_send_waiting_when_a_returning_connection_task_drops_both_halves_fails() {
    check_end_between::<false, true>();
}

/// The same when the panic's unwinding drops both halves.
#[test]
fn a_split_tls_send_waiting_when_a_panicking_connection_task_drops_both_halves_fails() {
    check_end_between::<true, true>();
}
