//! A connection whose peer closes first is still torn down when its task
//! returns, so its slot comes back. More connections than `max_connections`
//! are made one after another, each closed by the peer before the task
//! returns; the next connection must still be served.
//!
//! On the mio backend a peer's FIN (or a read error) marks the receive side
//! closed, and the close the returning task requested used to read that as
//! "already closing" and do nothing: the socket stayed open and the slot was
//! never released.

#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, ConnCtx, ParseResult, RinglineBuilder};

/// The tests share a counter, so they run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

const MAX_CONNECTIONS: u32 = 4;
/// More connections than slots, each closed by its peer first.
const ROUNDS: usize = 4 * MAX_CONNECTIONS as usize;
const REPLY: &[u8] = b"bye";

/// Connection tasks that have returned.
static RETURNED: AtomicUsize = AtomicUsize::new(0);

struct CountReturn;

impl Drop for CountReturn {
    fn drop(&mut self) {
        RETURNED.fetch_add(1, Ordering::SeqCst);
    }
}

/// Reads until the peer's end of stream, then replies (the peer may have
/// gone already, so the send may fail) and returns, which closes the
/// connection.
struct ReplyAfterEof;

impl AsyncEventHandler for ReplyAfterEof {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async move {
            let _guard = CountReturn;
            loop {
                let n = conn.with_data(|d| ParseResult::Consumed(d.len())).await;
                if n == 0 {
                    break;
                }
            }
            let _ = conn.send_nowait(REPLY);
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        ReplyAfterEof
    }
}

/// Whether `reply` is what a peer that half-closed first should read before
/// the end of stream. On mio the reply the task sends after the EOF is
/// delivered. On io_uring the runtime closes the connection on the peer's
/// FIN when nothing is queued, before the task runs, so the reply is
/// dropped (#371); there the test checks only the end of stream and the
/// slot.
fn reply_ok(reply: &[u8]) -> bool {
    reply == REPLY || (cfg!(has_io_uring) && reply.is_empty())
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Send a request, shut down the write half, and read until the server's end
/// of stream. Returns what was read, or the error if the end never came.
fn half_close_round_trip(addr: SocketAddr) -> std::io::Result<Vec<u8>> {
    let mut client = TcpStream::connect(addr)?;
    client.set_read_timeout(Some(Duration::from_secs(5)))?;
    client.write_all(b"hello")?;
    client.shutdown(Shutdown::Write)?;
    let mut reply = Vec::new();
    client.read_to_end(&mut reply)?;
    Ok(reply)
}

#[derive(Clone, Copy)]
enum PeerClose {
    /// The peer closes the socket entirely.
    Full,
    /// The peer shuts down its write half and goes on reading.
    WriteHalf,
}

fn run(how: PeerClose) {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    RETURNED.store(0, Ordering::SeqCst);

    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .recv_buffer(16, 1024)
        .max_connections(MAX_CONNECTIONS)
        .send_pool(16, 16384)
        .build()
        .expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<ReplyAfterEof>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");

    let mut failure = None;
    for i in 0..ROUNDS {
        match how {
            PeerClose::Full => {
                let mut client = TcpStream::connect(addr).expect("connect");
                client.write_all(b"hello").expect("write");
                drop(client);
                // One connection at a time: wait for its task to return.
                wait_until(&format!("round {i}'s task to return"), || {
                    RETURNED.load(Ordering::SeqCst) > i
                });
            }
            PeerClose::WriteHalf => match half_close_round_trip(addr) {
                Ok(reply) if reply_ok(&reply) => {}
                other => {
                    failure = Some(format!("round {i}: {other:?}"));
                    break;
                }
            },
        }
    }

    // Whichever way the earlier peers closed, a new connection is served:
    // it reads the reply, then the end of stream.
    let probe = if failure.is_none() {
        Some(half_close_round_trip(addr))
    } else {
        None
    };

    runtime.shutdown();
    for h in handles {
        h.join().expect("worker panicked").expect("worker failed");
    }

    if let Some(failure) = failure {
        panic!("a half-closed peer did not get the reply and the end of stream: {failure}");
    }
    let probe = probe.unwrap();
    assert!(
        matches!(&probe, Ok(reply) if reply_ok(reply)),
        "after {ROUNDS} peer-first closes ({MAX_CONNECTIONS} slots), \
         a new connection was not served: {probe:?}"
    );
}

/// Peers that close their socket entirely before the task returns.
#[test]
fn peer_full_close_first_releases_the_slot() {
    run(PeerClose::Full);
}

/// Peers that shut down their write half and keep reading: each reads the
/// reply, then the end of stream, and the slot comes back.
#[test]
fn peer_write_half_close_first_gets_reply_then_end_and_releases_the_slot() {
    run(PeerClose::WriteHalf);
}

/// Peers that close before the TLS handshake completes. No task exists yet
/// to close these connections, so the runtime must.
#[test]
fn peer_close_during_tls_handshake_releases_the_slot() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    let tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.into()], key.into())
        .unwrap();
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .recv_buffer(16, 4096)
        .max_connections(MAX_CONNECTIONS)
        .send_pool(16, 16384)
        .tls(ringline::TlsConfig::new(std::sync::Arc::new(tls)))
        .build()
        .expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<ReplyAfterEof>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");

    for _ in 0..ROUNDS {
        drop(TcpStream::connect(addr).expect("connect"));
    }

    // With no free slot the server closes a new connection at once. With
    // one, it waits for the ClientHello, so the read times out.
    wait_until("a free slot after the aborted handshakes", || {
        let mut client = TcpStream::connect(addr).expect("connect");
        client
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        matches!(client.read(&mut [0u8; 1]), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock)
    });

    runtime.shutdown();
    for h in handles {
        h.join().expect("worker panicked").expect("worker failed");
    }
}

/// More than the kernel buffers of a loopback connection hold, so most of it
/// is still queued in the runtime when the task returns.
#[cfg(not(has_io_uring))]
const LARGE_REPLY: usize = 32 * 1024 * 1024;

/// Reads until the peer's end of stream, queues a large reply and returns.
#[cfg(not(has_io_uring))]
struct LargeReplyAfterEof;

#[cfg(not(has_io_uring))]
impl AsyncEventHandler for LargeReplyAfterEof {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async move {
            while conn.with_data(|d| ParseResult::Consumed(d.len())).await != 0 {}
            conn.send_nowait(&vec![7u8; LARGE_REPLY]).expect("send");
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        LargeReplyAfterEof
    }
}

/// The close waits for the queued reply: a peer that starts reading only
/// after the task has returned receives all of it, then the end of stream.
/// mio only: io_uring refuses a send after the peer's FIN (#371).
#[cfg(not(has_io_uring))]
#[test]
fn queued_reply_survives_the_task_returning() {
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .max_connections(MAX_CONNECTIONS)
        .build()
        .expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<LargeReplyAfterEof>()
        .expect("launch");
    let mut client = TcpStream::connect(runtime.bound_addr().unwrap()).expect("connect");
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    client.shutdown(Shutdown::Write).expect("shutdown");
    // Leave the reply unread long enough for the task to return and the
    // kernel buffers to fill.
    std::thread::sleep(Duration::from_millis(500));
    let mut reply = Vec::new();
    let end = client.read_to_end(&mut reply);

    runtime.shutdown();
    for h in handles {
        h.join().expect("worker panicked").expect("worker failed");
    }
    assert!(end.is_ok(), "no end of stream: {end:?}");
    assert_eq!(reply.len(), LARGE_REPLY);
}

/// A TLS peer that sends its request and close_notify together, and goes on
/// reading, gets the reply: the close its close_notify requests takes the
/// sends the task makes on seeing the end. mio only: io_uring refuses a send
/// after the peer's end (#371).
#[cfg(not(has_io_uring))]
#[test]
fn tls_request_with_close_notify_gets_the_reply() {
    tls_close_notify_round_trip(false);
}

/// The same, with the request and close_notify in one write with the
/// client's last handshake message, so that the server reads them while it
/// completes the handshake.
#[cfg(not(has_io_uring))]
#[test]
fn tls_request_with_close_notify_and_handshake_end_gets_the_reply() {
    tls_close_notify_round_trip(true);
}

/// `with_handshake`: send the request and close_notify together with the
/// client's last handshake message. Otherwise send them once the server has
/// completed the handshake.
#[cfg(not(has_io_uring))]
fn tls_close_notify_round_trip(with_handshake: bool) {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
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
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .max_connections(MAX_CONNECTIONS)
        .tls(ringline::TlsConfig::new(std::sync::Arc::new(server)))
        .build()
        .expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<ReplyAfterEof>()
        .expect("launch");

    let mut sock = TcpStream::connect(runtime.bound_addr().unwrap()).expect("connect");
    sock.set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut tls =
        rustls::ClientConnection::new(client.into(), "localhost".try_into().unwrap()).unwrap();
    while tls.is_handshaking() {
        if tls.wants_write() {
            tls.write_tls(&mut sock).expect("handshake write");
        } else {
            assert_ne!(tls.read_tls(&mut sock).expect("handshake read"), 0);
            tls.process_new_packets().expect("handshake");
        }
    }
    if !with_handshake {
        while tls.wants_write() {
            tls.write_tls(&mut sock).expect("handshake write");
        }
        // The server sends its session tickets when it has completed the
        // handshake, so what follows is not read together with its end.
        assert_ne!(tls.read_tls(&mut sock).expect("session tickets"), 0);
        tls.process_new_packets().expect("session tickets");
    }
    // One write, so the server reads all of it in one pass.
    tls.writer().write_all(b"hello").unwrap();
    tls.send_close_notify();
    let mut records = Vec::new();
    while tls.wants_write() {
        tls.write_tls(&mut records).unwrap();
    }
    sock.write_all(&records).expect("write");
    let mut reply = Vec::new();
    let end = rustls::Stream::new(&mut tls, &mut sock).read_to_end(&mut reply);

    runtime.shutdown();
    for h in handles {
        h.join().expect("worker panicked").expect("worker failed");
    }
    assert_eq!(reply, REPLY, "end of stream: {end:?}");
}

/// Replies to its first request, asks the runtime to shut down and returns.
struct ReplyThenShutdown;

impl AsyncEventHandler for ReplyThenShutdown {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async move {
            conn.with_data(|d| ParseResult::Consumed(d.len())).await;
            conn.send_nowait(REPLY).expect("send");
            conn.request_shutdown();
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        ReplyThenShutdown
    }
}

/// The first reply on a connection reaches the peer when the worker shuts
/// down in the same loop pass: the close tries the socket before it waits.
#[test]
fn reply_before_a_shutdown_is_delivered() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .recv_buffer(16, 1024)
        .max_connections(MAX_CONNECTIONS)
        .send_pool(16, 16384)
        .build()
        .expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<ReplyThenShutdown>()
        .expect("launch");
    let mut client = TcpStream::connect(runtime.bound_addr().unwrap()).expect("connect");
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    client.write_all(b"hello").expect("write");
    let mut reply = Vec::new();
    let end = client.read_to_end(&mut reply);

    runtime.shutdown();
    for h in handles {
        h.join().expect("worker panicked").expect("worker failed");
    }
    assert_eq!(reply, REPLY, "end of stream: {end:?}");
}
