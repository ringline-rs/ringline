//! An awaited send of no bytes resolves `Ok(0)`: `conn.send(b"")` and, on
//! io_uring, a `send_chain` whose closure submits nothing.
//!
//! Nothing is submitted for either, so no completion can wake the waiter. On
//! an idle connection the future used to hang; with another awaited send in
//! flight it resolved with that send's result, and the other send's own
//! future then hung. Each case is run idle and with another send in flight,
//! on a plaintext and a TLS connection. The other send is also a chain, and
//! one that another task is parked on.
#![allow(clippy::manual_async_fn)]

use std::cell::Cell;
use std::future::Future;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::rc::Rc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, ConnCtx, ParseResult, RinglineBuilder};

/// What the empty send is: `SEND` or `CHAIN`.
static KIND: AtomicU8 = AtomicU8::new(SEND);
const SEND: u8 = 0;
#[cfg(has_io_uring)]
const CHAIN: u8 = 1;
/// The awaited send in flight when the empty one is made: `NONE`, `PLAIN`,
/// `PARKED` or `CHAINED`.
static OTHER: AtomicU8 = AtomicU8::new(NONE);
const NONE: u8 = 0;
/// A `send`, awaited by the same task after the empty one.
const PLAIN: u8 = 1;
/// A `send` its task is parked on while another task awaits the empty one.
const PARKED: u8 = 2;
/// A `send_chain` of two copies, awaited by the same task after the empty one.
#[cfg(has_io_uring)]
const CHAINED: u8 = 3;
/// The length of the other send.
const OTHER_LEN: usize = 4096;

/// An awaited send's outcome: its result, or `None` when it did not resolve.
type Outcome = Option<Result<u32, std::io::ErrorKind>>;
/// (the empty send's outcome, the other send's outcome if there was one).
static RESULTS: Mutex<Option<(Outcome, Option<Outcome>)>> = Mutex::new(None);
/// The tests share the statics above; run them one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

async fn settle(f: ringline::SendFuture) -> Outcome {
    match ringline::timeout(Duration::from_secs(2), f).await {
        Ok(r) => Some(r.map_err(|e| e.kind())),
        Err(_) => None,
    }
}

fn empty_send(conn: &ConnCtx) -> ringline::SendFuture {
    match KIND.load(Ordering::SeqCst) {
        SEND => conn.send(b"").expect("empty send"),
        #[cfg(has_io_uring)]
        CHAIN => conn.send_chain(|c| c.finish()).expect("empty chain"),
        _ => unreachable!(),
    }
}

struct Handler;

impl AsyncEventHandler for Handler {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async move {
            conn.with_data(|d| ParseResult::Consumed(d.len())).await;
            let other = match OTHER.load(Ordering::SeqCst) {
                NONE => None,
                PLAIN => Some(conn.send(&[b'a'; OTHER_LEN]).expect("other send")),
                PARKED => {
                    let other = conn.send(&[b'a'; OTHER_LEN]).expect("other send");
                    // The spawned task is polled after this one parks, in the
                    // same pass, so before the other send completes.
                    let empty = Rc::new(Cell::new(None));
                    let slot = empty.clone();
                    ringline::spawn(async move {
                        slot.set(settle(empty_send(&conn)).await);
                    })
                    .expect("spawn");
                    let other = settle(other).await;
                    *RESULTS.lock().unwrap() = Some((empty.get(), Some(other)));
                    return;
                }
                #[cfg(has_io_uring)]
                CHAINED => Some(
                    conn.send_chain(|c| {
                        let half = [b'a'; OTHER_LEN / 2];
                        c.copy(&half).copy(&half).finish()
                    })
                    .expect("other chain"),
                ),
                _ => unreachable!(),
            };
            let empty = settle(empty_send(&conn)).await;
            let other = match other {
                Some(f) => Some(settle(f).await),
                None => None,
            };
            *RESULTS.lock().unwrap() = Some((empty, other));
        }
    }

    fn create_for_worker(_: usize) -> Self {
        Handler
    }
}

fn server_tls() -> (ringline::TlsConfig, Arc<rustls::ClientConfig>) {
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
    (ringline::TlsConfig::new(Arc::new(server)), Arc::new(client))
}

fn run(kind: u8, other: u8, tls: bool) -> (Outcome, Option<Outcome>) {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    KIND.store(kind, Ordering::SeqCst);
    OTHER.store(other, Ordering::SeqCst);
    *RESULTS.lock().unwrap() = None;

    let mut builder = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .max_connections(4);
    let client_config = if tls {
        let (server, client) = server_tls();
        builder = builder.tls(server);
        Some(client)
    } else {
        None
    };
    let (rt, handles) = RinglineBuilder::new(builder.build().unwrap())
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<Handler>()
        .unwrap();

    let mut sock = TcpStream::connect(rt.bound_addr().unwrap()).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let client = client_config.map(|config| {
        let mut tls =
            rustls::ClientConnection::new(config, "localhost".try_into().unwrap()).unwrap();
        while tls.is_handshaking() || tls.wants_write() {
            tls.complete_io(&mut sock).unwrap();
        }
        tls.writer().write_all(b"x").unwrap();
        while tls.wants_write() {
            tls.write_tls(&mut sock).unwrap();
        }
        tls
    });
    if client.is_none() {
        sock.write_all(b"x").unwrap();
    }

    let deadline = Instant::now() + Duration::from_secs(10);
    let results = loop {
        if let Some(r) = RESULTS.lock().unwrap().take() {
            break r;
        }
        assert!(Instant::now() < deadline, "the task did not finish");
        std::thread::sleep(Duration::from_millis(10));
    };
    // Whatever reached the socket is not under test; only the results are.
    sock.set_nonblocking(true).unwrap();
    let mut buf = [0u8; 8192];
    while sock.read(&mut buf).is_ok_and(|n| n > 0) {}
    drop(client);
    drop(sock);
    rt.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
    results
}

fn check(kind: u8, other: u8, tls: bool) {
    let (empty, other_result) = run(kind, other, tls);
    assert_eq!(empty, Some(Ok(0)), "the empty send's result");
    if other != NONE {
        let other_result = other_result.expect("the other send was awaited");
        match other_result {
            // Under TLS the count is not the plaintext length on 0.6.x; it
            // must be the other send's own, non-zero, result.
            Some(Ok(n)) if tls => assert!(n > 0, "the other send resolved Ok(0)"),
            Some(Ok(n)) => assert_eq!(n as usize, OTHER_LEN, "the other send's result"),
            r => panic!("the other send did not resolve with its own result: {r:?}"),
        }
    }
}

#[test]
fn empty_send_idle_plaintext() {
    check(SEND, NONE, false);
}

#[test]
fn empty_send_behind_another_plaintext() {
    check(SEND, PLAIN, false);
}

#[test]
fn empty_send_idle_tls() {
    check(SEND, NONE, true);
}

#[test]
fn empty_send_behind_another_tls() {
    check(SEND, PLAIN, true);
}

#[cfg(has_io_uring)]
#[test]
fn empty_chain_idle_plaintext() {
    check(CHAIN, NONE, false);
}

#[cfg(has_io_uring)]
#[test]
fn empty_chain_behind_another_plaintext() {
    check(CHAIN, PLAIN, false);
}

#[cfg(has_io_uring)]
#[test]
fn empty_chain_idle_tls() {
    check(CHAIN, NONE, true);
}

#[cfg(has_io_uring)]
#[test]
fn empty_chain_behind_another_tls() {
    check(CHAIN, PLAIN, true);
}

#[test]
fn empty_send_while_a_task_is_parked_on_another_plaintext() {
    check(SEND, PARKED, false);
}

#[test]
fn empty_send_while_a_task_is_parked_on_another_tls() {
    check(SEND, PARKED, true);
}

#[cfg(has_io_uring)]
#[test]
fn empty_chain_while_a_task_is_parked_on_another() {
    check(CHAIN, PARKED, false);
}

#[cfg(has_io_uring)]
#[test]
fn empty_chain_behind_a_chain() {
    check(CHAIN, CHAINED, false);
}
