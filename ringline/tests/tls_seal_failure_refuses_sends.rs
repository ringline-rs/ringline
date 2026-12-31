//! After TLS output is lost, or after the record layer failed, a connection
//! must refuse every later send, including one made in the same poll, before
//! the Close is committed: a record sealed after the gap reaches the peer as
//! `bad_record_mac`, or as data out of order.
//!
//! - A TLS send that runs the send pool out partway through sealing drops
//!   the records sealed so far. Two cases: after the peer's close_notify (the
//!   task replies to a request it has read to the end), and on an open
//!   connection. Nothing may follow the gap, not even a close_notify.
//! - A record the server cannot open (a TLS protocol error) ends the
//!   connection with a fatal alert; the task's reply must be refused.
//!
//! io_uring only: the mio backend queues TLS sends without a pool bound.
#![cfg(has_io_uring)]
#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, ConnCtx, ParseResult, RinglineBuilder};

/// Whether the task waits for the peer's end of stream before sending.
static WAIT_EOF: AtomicBool = AtomicBool::new(false);
/// Whether the task sends a send wider than the pool first.
static SEND_BIG: AtomicBool = AtomicBool::new(true);
/// The results of the task's two sends: (big, small).
static RESULTS: Mutex<Option<(bool, bool)>> = Mutex::new(None);
/// The tests share the statics above; run them one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

struct Handler;

impl AsyncEventHandler for Handler {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async move {
            let wait_eof = WAIT_EOF.load(Ordering::SeqCst);
            loop {
                let n = conn.with_data(|d| ParseResult::Consumed(d.len())).await;
                if n == 0 || !wait_eof {
                    break;
                }
            }
            // Wider than the pool (8 x 16 KiB): sealing runs out partway.
            let big =
                SEND_BIG.load(Ordering::SeqCst) && conn.send_nowait(&vec![7u8; 1 << 20]).is_ok();
            let small = conn.send_nowait(b"after the gap").is_ok();
            *RESULTS.lock().unwrap() = Some((big, small));
        }
    }

    fn create_for_worker(_: usize) -> Self {
        Handler
    }
}

struct Peer {
    rt: ringline::ShutdownHandle,
    handles: Vec<std::thread::JoinHandle<Result<(), ringline::Error>>>,
    sock: TcpStream,
    tls: rustls::ClientConnection,
}

/// Start a server and complete a TLS handshake with it.
fn connect() -> Peer {
    *RESULTS.lock().unwrap() = None;
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    let cert = rustls::pki_types::CertificateDer::from(cert.cert);
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let server = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())
        .unwrap();
    let client_config = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .max_connections(4)
        .send_pool(8, 16384)
        .tls(ringline::TlsConfig::new(Arc::new(server)))
        .build()
        .unwrap();
    let (rt, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<Handler>()
        .unwrap();

    let mut sock = TcpStream::connect(rt.bound_addr().unwrap()).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut tls =
        rustls::ClientConnection::new(client_config, "localhost".try_into().unwrap()).unwrap();
    while tls.is_handshaking() || tls.wants_write() {
        tls.complete_io(&mut sock).unwrap();
    }
    // Let the server finish its side and start the task first.
    std::thread::sleep(Duration::from_millis(200));
    Peer {
        rt,
        handles,
        sock,
        tls,
    }
}

/// Wait for the task's results, then stop the server.
fn finish(peer: Peer) -> (bool, bool) {
    let Peer {
        rt,
        handles,
        sock,
        tls,
    } = peer;
    drop(tls);
    drop(sock);
    let deadline = Instant::now() + Duration::from_secs(10);
    let results = loop {
        if let Some(r) = *RESULTS.lock().unwrap() {
            break r;
        }
        assert!(Instant::now() < deadline, "the task did not run");
        std::thread::sleep(Duration::from_millis(10));
    };
    rt.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
    results
}

fn seal_failure(wait_eof: bool) {
    WAIT_EOF.store(wait_eof, Ordering::SeqCst);
    SEND_BIG.store(true, Ordering::SeqCst);
    let mut peer = connect();
    peer.tls.writer().write_all(b"hi").unwrap();
    if wait_eof {
        peer.tls.send_close_notify();
    }
    while peer.tls.wants_write() {
        peer.tls.write_tls(&mut peer.sock).unwrap();
    }
    // Read until the server closes. Nothing may follow the gap: no
    // close_notify sealed behind it (which the client would reject as
    // `bad_record_mac`, `InvalidData`), just the end of the stream.
    let mut out = Vec::new();
    let read = rustls::Stream::new(&mut peer.tls, &mut peer.sock).read_to_end(&mut out);
    let (big, small) = finish(peer);

    let err = read.expect_err("the stream ended cleanly despite the gap");
    assert_eq!(
        err.kind(),
        std::io::ErrorKind::UnexpectedEof,
        "a record followed the gap (wait_eof = {wait_eof}): {err}"
    );
    assert!(!big, "the send wider than the pool was accepted");
    assert!(
        !small,
        "a send after the failed sealing was accepted (wait_eof = {wait_eof})"
    );
}

#[test]
fn a_send_after_a_failed_tls_seal_is_refused() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    seal_failure(true);
    seal_failure(false);
}

#[test]
fn a_reply_after_a_tls_protocol_error_is_refused() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    WAIT_EOF.store(true, Ordering::SeqCst);
    SEND_BIG.store(false, Ordering::SeqCst);
    let mut peer = connect();
    // An application-data record the server cannot open.
    let mut record = vec![0x17, 0x03, 0x03, 0x00, 0x20];
    record.extend_from_slice(&[0x5a; 0x20]);
    peer.sock.write_all(&record).unwrap();
    let mut out = Vec::new();
    let _ = peer.sock.read_to_end(&mut out);
    let (_, small) = finish(peer);
    assert!(!small, "a reply after the fatal alert was accepted");
}
