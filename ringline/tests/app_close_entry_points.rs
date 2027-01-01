//! Every send entry point refuses a send made after the application's
//! `close()`, with `NotConnected`, a `forward_to_conn` into the closed
//! connection fails with `EPIPE`, and the peer receives none of them
//! (RINGLINE-223).
//!
//! The client opens two connections. The server keeps the first one's
//! `SendHalf` (the sink), and when the second one's request arrives it
//! closes the sink, then tries each entry point on it, and a
//! `forward_to_conn` from the second connection into it. The first client
//! must read the bytes sent before the close and then the end.
//!
//! The `*_after_the_task_returns_*` tests end the sink with its connection
//! task's return instead of `close()` (RINGLINE-226): the sink's task
//! returns once the second connection's request arrives, and the entry
//! points are tried after that, with the same results.
//!
//! A bounded send already waiting for send-pool capacity at the close is
//! covered by `ticket_order.rs`'s
//! `close_fails_a_bounded_send_waiting_on_the_connection`, and one waiting
//! at the task's return by `task_return_refuses_sends.rs`.

#![allow(clippy::manual_async_fn)]

use std::cell::RefCell;
use std::future::Future;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ringline::{
    AsyncEventHandler, ConfigBuilder, Connection, ParseResult, RinglineBuilder, SendHalf, SendPart,
};

/// The tests share the statics, so they run one at a time under
/// `cargo test` (nextest runs each in a process of its own).
static SERIAL: Mutex<()> = Mutex::new(());

/// Each entry point and how it ended: `Ok` or the error's kind and message.
static RESULTS: Mutex<Vec<(&'static str, String)>> = Mutex::new(Vec::new());
static DONE: Mutex<bool> = Mutex::new(false);
/// The sink is ended by its task's return, not by `close()`.
static BY_RETURN: AtomicBool = AtomicBool::new(false);
/// Set by the second connection's task: the sink's task returns now.
static RETURN_NOW: AtomicBool = AtomicBool::new(false);
/// Set by the sink's task as it returns.
static RETURNED: AtomicBool = AtomicBool::new(false);

/// Sent on the sink before the close, followed by `FILL_SENDS` sends of
/// `FILL_LEN` bytes of `FILL_BYTE`; the peer must read exactly these.
const BEFORE: &[u8] = b"before the close";
/// The fill keeps bytes queued on the sink while the entry points are
/// tried, since the peer does not read until later: the sink's Close then
/// waits for them, and its slot still holds it, so a send that is not
/// refused is accepted rather than refused as stale.
const FILL_SENDS: usize = 512;
const FILL_LEN: usize = 16384;
const FILL_BYTE: u8 = b'f';

thread_local! {
    /// The first connection's send half, on the single worker.
    static SINK: RefCell<Option<SendHalf>> = const { RefCell::new(None) };
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn record<T>(name: &'static str, r: std::io::Result<T>) {
    let s = match r {
        Ok(_) => "Ok".to_string(),
        Err(e) => format!("{:?}: {e}", e.kind()),
    };
    lock(&RESULTS).push((name, s));
}

struct Closer;

impl AsyncEventHandler for Closer {
    fn on_accept(&self, conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            let (mut tx, mut rx) = conn.split();
            if rx.with_data(|d| ParseResult::Consumed(d.len())).await == 0 {
                return;
            }
            let Some(mut sink) = SINK.with(|s| s.borrow_mut().take()) else {
                // The first connection: send what must arrive, and keep the
                // send half for the second connection's task.
                drop(tx.send(BEFORE).expect("the send before the close"));
                for _ in 0..FILL_SENDS {
                    drop(tx.send(&[FILL_BYTE; FILL_LEN]).expect("a fill send"));
                }
                SINK.with(|s| *s.borrow_mut() = Some(tx));
                // Keep the receive half alive: dropping both halves would
                // close the connection.
                let start = Instant::now();
                while start.elapsed() < Duration::from_secs(10) {
                    if RETURN_NOW.load(Ordering::SeqCst) {
                        RETURNED.store(true, Ordering::SeqCst);
                        break;
                    }
                    ringline::sleep(Duration::from_millis(1)).await;
                }
                drop(rx);
                return;
            };
            // The client sends the forward's bytes behind its request.
            let _ = rx.recv_ready().await;
            if BY_RETURN.load(Ordering::SeqCst) {
                // The sink's task returns; its return closes the sink in the
                // poll that returns, before this task runs again.
                RETURN_NOW.store(true, Ordering::SeqCst);
                while !RETURNED.load(Ordering::SeqCst) {
                    ringline::sleep(Duration::from_millis(1)).await;
                }
                ringline::yield_now().await;
            } else {
                sink.close();
            }
            // First, in the poll that closed, while the sink's slot still
            // holds it: once its Close has completed, a forward into it is
            // refused with `EPIPE` for the stale slot, whatever the close.
            record(
                "forward_to_conn (into the closed connection)",
                rx.forward_to_conn(&mut sink, 7)
                    .await
                    .map_err(|e| std::io::Error::new(e.error().kind(), e.error().to_string())),
            );
            record("send", sink.send(b"send"));
            record(
                "send_parts().build",
                sink.send_parts().build(|b| b.copy(b"build").submit()),
            );
            record(
                "send_parts().submit_batch",
                sink.send_parts()
                    .submit_batch(vec![SendPart::Copy(b"submit_batch")]),
            );
            let admitted = sink
                .send_parts()
                .submit_batch_admitted(vec![SendPart::Copy(b"submit_batch_admitted")])
                .await;
            record(
                "send_parts().submit_batch_admitted",
                admitted.map_err(|r| r.error),
            );
            record("send_admitted", sink.send_admitted(b"send_admitted").await);
            record(
                "send_backpressured",
                sink.send_backpressured(b"send_backpressured").await,
            );
            record(
                "forward_recv_buf",
                sink.forward_recv_buf(b"forward_recv_buf"),
            );
            *lock(&DONE) = true;
            drop(sink);
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        Closer
    }
}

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

/// A connected client, plaintext or TLS.
enum Client {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

impl Client {
    fn connect(addr: SocketAddr, tls: Option<&Arc<rustls::ClientConfig>>) -> Client {
        let sock = TcpStream::connect(addr).expect("connect");
        sock.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        match tls {
            None => Client::Plain(sock),
            Some(cc) => {
                let conn =
                    rustls::ClientConnection::new(cc.clone(), "localhost".try_into().unwrap())
                        .unwrap();
                Client::Tls(Box::new(rustls::StreamOwned::new(conn, sock)))
            }
        }
    }

    fn write(&mut self, data: &[u8]) {
        match self {
            Client::Plain(s) => s.write_all(data).unwrap(),
            Client::Tls(s) => {
                s.write_all(data).unwrap();
                s.flush().unwrap();
            }
        }
    }

    /// Reads to the end; returns the bytes.
    fn read_to_end(&mut self) -> Vec<u8> {
        let mut buf = [0u8; 4096];
        let mut got = Vec::new();
        loop {
            let r = match self {
                Client::Plain(s) => s.read(&mut buf),
                Client::Tls(s) => s.read(&mut buf),
            };
            match r {
                Ok(0) => break,
                Ok(k) => got.extend_from_slice(&buf[..k]),
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => panic!("read after {} bytes: {e}", got.len()),
            }
        }
        got
    }
}

fn case(tls: bool, by_return: bool) {
    let _serial = lock(&SERIAL);
    lock(&RESULTS).clear();
    *lock(&DONE) = false;
    BY_RETURN.store(by_return, Ordering::SeqCst);
    RETURN_NOW.store(false, Ordering::SeqCst);
    RETURNED.store(false, Ordering::SeqCst);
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
    let (runtime, handles) = RinglineBuilder::new(b.build().expect("valid config"))
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<Closer>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");
    let cc = configs.as_ref().map(|c| &c.client);

    let mut sink = Client::connect(addr, cc);
    sink.write(b"first");
    // Let the server keep the first connection's send half.
    std::thread::sleep(Duration::from_millis(200));
    let mut source = Client::connect(addr, cc);
    source.write(b"second");
    std::thread::sleep(Duration::from_millis(100));
    source.write(b"forward");
    // Leave the fill unread while the server tries the entry points.
    std::thread::sleep(Duration::from_millis(200));

    let got = sink.read_to_end();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !*lock(&DONE) {
        assert!(Instant::now() < deadline, "the server task did not finish");
        std::thread::sleep(Duration::from_millis(1));
    }
    let results = lock(&RESULTS).clone();
    for (name, r) in &results {
        eprintln!("{name}: {r}");
    }
    let accepted: Vec<_> = results
        .iter()
        .filter(|(name, r)| {
            if name.starts_with("forward_to_conn") {
                !r.starts_with("BrokenPipe")
            } else {
                !r.starts_with("NotConnected")
            }
        })
        .collect();
    assert!(
        accepted.is_empty(),
        "entry points not refused after {}: {accepted:?}",
        if by_return {
            "the task's return"
        } else {
            "close()"
        }
    );
    assert_eq!(results.len(), 8, "every entry point ran: {results:?}");
    let mut expected = BEFORE.to_vec();
    expected.resize(BEFORE.len() + FILL_SENDS * FILL_LEN, FILL_BYTE);
    assert_eq!(
        got.len(),
        expected.len(),
        "the peer got {} bytes, not the {} sent before the end",
        got.len(),
        expected.len()
    );
    assert!(got == expected, "the peer's bytes differ from those sent");
    drop(source);
    runtime.shutdown();
    for h in handles {
        h.join().expect("worker panicked").expect("worker failed");
    }
}

#[test]
fn every_send_entry_point_is_refused_after_close_plaintext() {
    case(false, false);
}

#[test]
fn every_send_entry_point_is_refused_after_close_tls() {
    case(true, false);
}

#[test]
fn every_send_entry_point_is_refused_after_the_task_returns_plaintext() {
    case(false, true);
}

#[test]
fn every_send_entry_point_is_refused_after_the_task_returns_tls() {
    case(true, true);
}
