//! A task that reads to the peer's end of stream and then replies, in the
//! poll the end woke it for, gets the reply delivered whole: plaintext and
//! TLS (close_notify, with and without a FIN after it), small and larger
//! than the kernel's socket buffers. On io_uring the peer's FIN used to
//! commit the Close before the task was polled, so the reply was refused
//! (#371).
//!
//! Each test makes its connections one after another against a small
//! `max_connections`, so a slot that does not come back stops the run.

#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, Config, ConfigBuilder, ConnCtx, ParseResult, RinglineBuilder};

/// The tests share the handler's statics, so they run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

const MAX_CONNECTIONS: u32 = 4;
const RUNS: usize = 100;
const LARGE: usize = 4 * 1024 * 1024;

/// The reply's length; 0 means echo what was read.
static REPLY_LEN: AtomicUsize = AtomicUsize::new(0);
/// How many awaited sends the reply is split into: each part is sent in
/// the poll the previous part's completion woke the task for.
static REPLY_PARTS: AtomicUsize = AtomicUsize::new(1);
/// io_uring: send the reply as a two-part `send_chain`, then a tail with
/// `send_nowait` in the poll the chain's completion woke the task for.
static REPLY_CHAIN: AtomicBool = AtomicBool::new(false);
/// Sends the task's reply was refused or failed.
static SEND_FAILURES: AtomicUsize = AtomicUsize::new(0);
/// Connection tasks that have started (on TLS, after the handshake).
static ACCEPTED: AtomicUsize = AtomicUsize::new(0);
/// Connection tasks that have returned.
static RETURNED: AtomicUsize = AtomicUsize::new(0);

struct CountReturn;

impl Drop for CountReturn {
    fn drop(&mut self) {
        RETURNED.fetch_add(1, Ordering::SeqCst);
    }
}

fn reply_for(request: &[u8], len: usize) -> Vec<u8> {
    if len == 0 {
        request.to_vec()
    } else {
        (0..len).map(|i| (i % 251) as u8).collect()
    }
}

/// Reads to the end of stream, then sends its reply in the same poll and
/// awaits it.
struct ReplyAtEof;

impl AsyncEventHandler for ReplyAtEof {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async move {
            ACCEPTED.fetch_add(1, Ordering::SeqCst);
            let _guard = CountReturn;
            let mut request = Vec::new();
            loop {
                let n = conn
                    .with_data(|d| {
                        request.extend_from_slice(d);
                        ParseResult::Consumed(d.len())
                    })
                    .await;
                if n == 0 {
                    break;
                }
            }
            let reply = reply_for(&request, REPLY_LEN.load(Ordering::SeqCst));
            #[cfg(has_io_uring)]
            if REPLY_CHAIN.load(Ordering::SeqCst) {
                let (head, tail) = reply.split_at(reply.len() / 2);
                let (a, b) = head.split_at(head.len() / 2);
                let sent = match conn.send_chain(|c| c.copy(a).copy(b).finish()) {
                    Ok(fut) => fut.await.is_ok() && conn.send_nowait(tail).is_ok(),
                    Err(_) => false,
                };
                if !sent {
                    SEND_FAILURES.fetch_add(1, Ordering::SeqCst);
                }
                return;
            }
            let parts = REPLY_PARTS.load(Ordering::SeqCst).max(1);
            for part in reply.chunks(reply.len().div_ceil(parts).max(1)) {
                match conn.send(part) {
                    Ok(fut) => {
                        if fut.await.is_err() {
                            SEND_FAILURES.fetch_add(1, Ordering::SeqCst);
                            break;
                        }
                    }
                    Err(_) => {
                        SEND_FAILURES.fetch_add(1, Ordering::SeqCst);
                        break;
                    }
                }
            }
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        ReplyAtEof
    }
}

fn builder() -> ConfigBuilder {
    ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .max_connections(MAX_CONNECTIONS)
        // A copied send takes its pool slots when it is made on io_uring:
        // room for one large reply (TLS records straddle slots).
        .send_pool((LARGE / 16384 + 64) as u16, 16384)
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

type Workers = Vec<std::thread::JoinHandle<Result<(), ringline::Error>>>;

fn launch(config: Config) -> (ringline::ShutdownHandle, Workers, SocketAddr) {
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<ReplyAtEof>()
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

fn plaintext(reply_len: usize) {
    plaintext_in_parts(reply_len, 1);
}

fn plaintext_in_parts(reply_len: usize, parts: usize) {
    plaintext_with(reply_len, parts, false);
}

fn plaintext_with(reply_len: usize, parts: usize, chain: bool) {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    REPLY_LEN.store(reply_len, Ordering::SeqCst);
    REPLY_PARTS.store(parts, Ordering::SeqCst);
    REPLY_CHAIN.store(chain, Ordering::SeqCst);
    SEND_FAILURES.store(0, Ordering::SeqCst);
    let (runtime, handles, addr) = launch(builder().build().expect("valid config"));
    let request = b"hello";
    let expected = reply_for(request, reply_len);
    let mut failures = Vec::new();
    for i in 0..RUNS {
        let result = (|| -> std::io::Result<Vec<u8>> {
            let mut client = TcpStream::connect(addr)?;
            client.set_read_timeout(Some(Duration::from_secs(10)))?;
            // The request and the FIN, back to back.
            client.write_all(request)?;
            client.shutdown(Shutdown::Write)?;
            let mut reply = Vec::new();
            client.read_to_end(&mut reply)?;
            Ok(reply)
        })();
        match result {
            Ok(reply) if reply == expected => {}
            Ok(reply) => failures.push(format!("run {i}: {} bytes", reply.len())),
            Err(e) => failures.push(format!("run {i}: {e}")),
        }
    }
    stop(runtime, handles);
    assert!(
        failures.is_empty(),
        "{} of {RUNS} replies of {reply_len} bytes lost ({} sends failed): {:?}",
        failures.len(),
        SEND_FAILURES.load(Ordering::SeqCst),
        &failures[..failures.len().min(5)]
    );
    assert_eq!(SEND_FAILURES.load(Ordering::SeqCst), 0);
}

#[test]
fn plaintext_small_reply_after_fin_is_delivered() {
    plaintext(0);
}

#[test]
fn plaintext_large_reply_after_fin_is_delivered() {
    plaintext(LARGE);
}

/// With `settled`, the client's last handshake message goes out on its own
/// and the client waits until the server has finished the handshake and
/// started the task before it sends the request, so the end of stream is
/// read by an established connection, not with the handshake's end.
fn tls(reply_len: usize, fin: bool, settled: bool) {
    tls_in_parts(reply_len, fin, settled, 1);
}

fn tls_in_parts(reply_len: usize, fin: bool, settled: bool, parts: usize) {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    REPLY_LEN.store(reply_len, Ordering::SeqCst);
    REPLY_PARTS.store(parts, Ordering::SeqCst);
    REPLY_CHAIN.store(false, Ordering::SeqCst);
    SEND_FAILURES.store(0, Ordering::SeqCst);
    ACCEPTED.store(0, Ordering::SeqCst);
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
    let config = builder()
        .tls(ringline::TlsConfig::new(Arc::new(server)))
        .build()
        .expect("valid config");
    let (runtime, handles, addr) = launch(config);
    let request = b"hello";
    let expected = reply_for(request, reply_len);
    let mut failures = Vec::new();
    for i in 0..RUNS {
        let result = (|| -> std::io::Result<Vec<u8>> {
            let mut sock = TcpStream::connect(addr)?;
            sock.set_read_timeout(Some(Duration::from_secs(10)))?;
            let mut tls = rustls::ClientConnection::new(
                client_config.clone(),
                "localhost".try_into().unwrap(),
            )
            .unwrap();
            while tls.is_handshaking() {
                if tls.wants_write() {
                    tls.write_tls(&mut sock)?;
                } else {
                    if tls.read_tls(&mut sock)? == 0 {
                        return Err(std::io::ErrorKind::UnexpectedEof.into());
                    }
                    tls.process_new_packets().map_err(std::io::Error::other)?;
                }
            }
            if settled {
                while tls.wants_write() {
                    tls.write_tls(&mut sock)?;
                }
                wait_until(&format!("run {i}'s handshake to finish"), || {
                    ACCEPTED.load(Ordering::SeqCst) > i
                });
            }
            // The request, close_notify and (optionally) the FIN, in one
            // write (unless settled, with the client's last handshake
            // message, so the server may read them in one pass).
            tls.writer().write_all(request)?;
            tls.send_close_notify();
            let mut records = Vec::new();
            while tls.wants_write() {
                tls.write_tls(&mut records)?;
            }
            sock.write_all(&records)?;
            if fin {
                sock.shutdown(Shutdown::Write)?;
            }
            let mut reply = Vec::new();
            let end = rustls::Stream::new(&mut tls, &mut sock).read_to_end(&mut reply);
            match end {
                Ok(_) => Ok(reply),
                // The server closes without its own close_notify.
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(reply),
                Err(e) => Err(e),
            }
        })();
        match result {
            Ok(reply) if reply == expected => {}
            Ok(reply) => failures.push(format!("run {i}: {} bytes", reply.len())),
            Err(e) => failures.push(format!("run {i}: {e}")),
        }
    }
    stop(runtime, handles);
    assert!(
        failures.is_empty(),
        "{} of {RUNS} TLS replies of {reply_len} bytes lost (fin: {fin}, settled: {settled}, \
         {} sends failed): {:?}",
        failures.len(),
        SEND_FAILURES.load(Ordering::SeqCst),
        &failures[..failures.len().min(5)]
    );
    assert_eq!(SEND_FAILURES.load(Ordering::SeqCst), 0);
}

#[test]
fn tls_small_reply_after_close_notify_is_delivered() {
    tls(0, false, false);
}

#[test]
fn tls_small_reply_after_close_notify_and_fin_is_delivered() {
    tls(0, true, false);
}

#[test]
fn tls_large_reply_after_close_notify_is_delivered() {
    tls(LARGE, false, false);
}

#[test]
fn tls_large_reply_after_close_notify_and_fin_is_delivered() {
    tls(LARGE, true, false);
}

/// A reply in three awaited sends, each made in the poll the previous
/// one's completion woke the task for: the Close waits for the drain after
/// that poll, so every part is delivered.
#[test]
fn plaintext_reply_in_awaited_parts_after_fin_is_delivered() {
    plaintext_in_parts(1024, 3);
}

#[test]
fn plaintext_large_reply_in_awaited_parts_after_fin_is_delivered() {
    plaintext_in_parts(LARGE, 3);
}

// io_uring only: on mio (0.6.x) the third awaited part is accepted but never
// reaches the peer after its close_notify (100 of 100 runs deliver two of
// three parts). That fault predates this backport, which does not change
// mio.
#[cfg(has_io_uring)]
#[test]
fn tls_reply_in_awaited_parts_after_close_notify_and_fin_is_delivered() {
    tls_in_parts(1024, true, true, 3);
}

// io_uring only: on mio (0.6.x) the third awaited part is accepted but never
// reaches the peer after its close_notify (100 of 100 runs deliver two of
// three parts). That fault predates this backport, which does not change
// mio.
#[cfg(has_io_uring)]
#[test]
fn tls_large_reply_in_awaited_parts_after_close_notify_is_delivered() {
    tls_in_parts(LARGE, false, true, 3);
}

/// io_uring: a reply sent as an awaited `send_chain`, then a tail sent in
/// the poll the chain's completion woke the task for.
#[cfg(has_io_uring)]
#[test]
fn plaintext_chain_reply_after_fin_is_delivered() {
    plaintext_with(4096, 1, true);
}

/// The server has finished the handshake before the client sends: the
/// close_notify is read by an established connection.
#[test]
fn tls_small_reply_after_close_notify_on_an_established_connection_is_delivered() {
    tls(0, false, true);
}

#[test]
fn tls_small_reply_after_close_notify_and_fin_on_an_established_connection_is_delivered() {
    tls(0, true, true);
}

#[test]
fn tls_large_reply_after_close_notify_on_an_established_connection_is_delivered() {
    tls(LARGE, false, true);
}

#[test]
fn tls_large_reply_after_close_notify_and_fin_on_an_established_connection_is_delivered() {
    tls(LARGE, true, true);
}

/// 5,000 connections, each closed first by its peer (alternately a full
/// close and a half-close that reads the reply), against 4 slots: every
/// slot comes back.
#[test]
fn many_peer_first_closes_return_every_slot() {
    const CONNECTIONS: usize = 5000;
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    REPLY_LEN.store(0, Ordering::SeqCst);
    REPLY_PARTS.store(1, Ordering::SeqCst);
    REPLY_CHAIN.store(false, Ordering::SeqCst);
    RETURNED.store(0, Ordering::SeqCst);
    let (runtime, handles, addr) = launch(builder().build().expect("valid config"));
    for i in 0..CONNECTIONS {
        let mut client = TcpStream::connect(addr).expect("connect");
        client
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        client.write_all(b"hello").expect("write");
        if i % 2 == 0 {
            drop(client);
        } else {
            client.shutdown(Shutdown::Write).expect("shutdown");
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).expect("end of stream");
            assert_eq!(reply, b"hello", "connection {i}");
        }
        // One at a time: wait for its task to return.
        wait_until(&format!("connection {i}'s task to return"), || {
            RETURNED.load(Ordering::SeqCst) > i
        });
    }
    // The slots are back: a new connection is served.
    let mut client = TcpStream::connect(addr).expect("connect");
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    client.write_all(b"probe").unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).expect("probe end of stream");
    stop(runtime, handles);
    assert_eq!(reply, b"probe");
}
