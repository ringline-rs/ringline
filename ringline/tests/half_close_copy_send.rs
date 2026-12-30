#![allow(clippy::manual_async_fn)]
//! A peer that shuts down its write half and then stops reading for 2 s must
//! not make the worker spin on a copied send, and must get the whole of the
//! send once it reads again.
//!
//! On io_uring a copy send that finds no room returns `-EAGAIN` and waits on
//! a `POLLOUT` poll. After the peer's FIN that poll completes at once with
//! `POLLRDHUP` and without `POLLOUT`; resubmitting on it spun: thousands of
//! `-EAGAIN` completions in the 2 s pause (RINGLINE-187). Each test counts
//! them (`metrics::pool::SEND_EAGAIN`) during the pause, one test per
//! copy-send path:
//!
//! - `Send` (one pool slot per send),
//! - `SendMsgCoalesced` (a send larger than a slot, its slots gathered),
//! - `TlsSend`,
//! - `SendRecvBufsCoalesced` (`forward_held`),
//! - `ForwardWrite` (`forward_to` a socket).

use std::future::Future;
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, ConnCtx, ParseResult, RinglineBuilder};

/// The counter is process-wide: one test at a time.
static SERIAL: Mutex<()> = Mutex::new(());

/// More than the socket buffers on the way hold (about 4 MiB on loopback
/// here), so the send waits for room during the pause.
const BODY_LEN: usize = 8 * 1024 * 1024;
/// For the handshake and the first byte, on a loaded host.
const START_TIMEOUT: Duration = Duration::from_secs(20);
const PAUSE: Duration = Duration::from_secs(2);
/// At most this many `-EAGAIN` completions in the pause (the zero-copy send's
/// backoff, 1 ms doubling to 64 ms, gives about 31 in 2 s).
const MAX_EAGAIN: u64 = 100;

fn pattern(i: usize) -> u8 {
    (i.wrapping_mul(7).wrapping_add(13) % 251) as u8
}

fn body(len: usize) -> Vec<u8> {
    (0..len).map(pattern).collect()
}

fn eagain() -> u64 {
    ringline::metrics::POOL
        .value(ringline::metrics::pool::SEND_EAGAIN)
        .unwrap_or(0)
}

fn config() -> ConfigBuilder {
    config_slots(1024, 16 * 1024)
}

fn config_slots(slots: u16, slot_size: u32) -> ConfigBuilder {
    ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .recv_buffer(64, 4096)
        .max_connections(16)
        // Room for the whole body: it is queued before the peer's FIN, which
        // starts a close that refuses later sends.
        .send_pool(slots, slot_size)
}

/// Queues the body in sends of `chunk` bytes once the peer has sent a byte,
/// and awaits the last. The task then ends, which closes the connection.
async fn send_body(conn: ConnCtx, chunk: usize) {
    if conn
        .with_data(|data| ParseResult::Consumed(data.len()))
        .await
        == 0
    {
        return;
    }
    let body = body(BODY_LEN);
    let (head, last) = body.split_at(BODY_LEN - chunk);
    for part in head.chunks(chunk) {
        conn.send_nowait(part).expect("queue a send");
    }
    let _ = conn.send(last).expect("queue the last send").await;
}

struct SmallSends;
impl AsyncEventHandler for SmallSends {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        // At most a pool slot each: every send is one `Send`.
        send_body(conn, 16 * 1024)
    }
    fn create_for_worker(_id: usize) -> Self {
        SmallSends
    }
}

struct LargeSends;
impl AsyncEventHandler for LargeSends {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        // 16 slots each: after the first, the slots go out gathered in a
        // `SendMsgCoalesced`.
        send_body(conn, 256 * 1024)
    }
    fn create_for_worker(_id: usize) -> Self {
        LargeSends
    }
}

/// The reading peer, once the send is under way: wait for the send to fill
/// the socket, shut down the write half, and stop reading for `PAUSE`.
/// Returns the `-EAGAIN` count in the pause.
fn half_close_and_pause(tcp: &TcpStream) -> u64 {
    tcp.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    std::thread::sleep(Duration::from_millis(300));
    tcp.shutdown(Shutdown::Write).unwrap();
    std::thread::sleep(Duration::from_millis(50));
    let start = eagain();
    std::thread::sleep(PAUSE);
    eagain() - start
}

/// Reads until `buf` is full, the stream ends, or nothing arrives for 10 s.
fn read_full(stream: &mut impl Read, buf: &mut [u8]) -> usize {
    let mut n = 0;
    let mut last = Instant::now();
    while n < buf.len() {
        match stream.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => {
                n += k;
                last = Instant::now();
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                assert!(last.elapsed() < Duration::from_secs(10), "stalled at {n}");
            }
            Err(e) => panic!("read at {n}: {e}"),
        }
    }
    n
}

fn check_body(got: &[u8], n: usize) {
    assert_eq!(n, got.len(), "bytes received");
    let first_bad = (0..n).find(|&i| got[i] != pattern(i));
    assert_eq!(first_bad, None, "the body differs");
}

fn check_eagain(path: &str, n: u64) {
    eprintln!("{path}: {n} -EAGAIN completions in a {PAUSE:?} pause");
    if cfg!(has_io_uring) {
        assert!(
            n <= MAX_EAGAIN,
            "{path}: {n} -EAGAIN completions in the pause: the worker spins"
        );
    }
}

fn plain_case<H: AsyncEventHandler>(path: &str, config: ConfigBuilder) {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (runtime, handles) = RinglineBuilder::new(config.build().expect("config"))
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<H>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");

    let mut stream = TcpStream::connect(addr).expect("connect");
    stream.set_read_timeout(Some(START_TIMEOUT)).unwrap();
    stream.write_all(b"x").unwrap();
    let tcp = stream.try_clone().unwrap();
    // The handler queues the whole body before it first waits, so once a byte
    // of it is here the FIN cannot make the runtime refuse the rest.
    let mut got = vec![0u8; BODY_LEN];
    stream.read_exact(&mut got[..1]).expect("the body starts");
    let n_eagain = half_close_and_pause(&tcp);
    let n = 1 + read_full(&mut stream, &mut got[1..]);

    runtime.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
    check_body(&got, n);
    check_eagain(path, n_eagain);
}

#[test]
fn send_does_not_spin_on_a_half_closed_peer() {
    plain_case::<SmallSends>("Send", config());
}

/// One pool slot per send still, but each slot is 256 KiB.
#[test]
fn send_of_a_large_slot_does_not_spin_on_a_half_closed_peer() {
    plain_case::<LargeSends>("Send (256 KiB slots)", config_slots(64, 256 * 1024));
}

#[test]
fn coalesced_send_does_not_spin_on_a_half_closed_peer() {
    plain_case::<LargeSends>("SendMsgCoalesced", config());
}

// ── TLS ─────────────────────────────────────────────────────────────────

struct TlsSends;
impl AsyncEventHandler for TlsSends {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        send_body(conn, 64 * 1024)
    }
    fn create_for_worker(_id: usize) -> Self {
        TlsSends
    }
}

#[test]
fn tls_send_does_not_spin_on_a_half_closed_peer() {
    use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};

    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let key = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    let cert_der = CertificateDer::from(cert.cert);
    let server = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key.into())
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let client: Arc<rustls::ClientConfig> = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth()
        .into();

    let config = config()
        .tls(ringline::TlsConfig::new(Arc::new(server)))
        .build()
        .expect("config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<TlsSends>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");

    let name: ServerName<'_> = "localhost".try_into().unwrap();
    let mut tls = rustls::ClientConnection::new(client, name).unwrap();
    let mut tcp = TcpStream::connect(addr).expect("connect");
    tcp.set_read_timeout(Some(START_TIMEOUT)).unwrap();
    let shut = tcp.try_clone().unwrap();
    let mut stream = rustls::Stream::new(&mut tls, &mut tcp);
    stream.write_all(b"x").unwrap();
    stream.flush().unwrap();
    let mut got = vec![0u8; BODY_LEN];
    stream.read_exact(&mut got[..1]).expect("the body starts");
    let n_eagain = half_close_and_pause(&shut);
    let n = 1 + read_full(&mut stream, &mut got[1..]);

    runtime.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
    check_body(&got, n);
    check_eagain("TlsSend", n_eagain);
}

// ── forward_held (SendRecvBufsCoalesced) ────────────────────────────────

/// Echoes what it receives with `forward_held`.
struct ForwardHeldEcho;
impl AsyncEventHandler for ForwardHeldEcho {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async move {
            conn.enable_recv_forward();
            loop {
                conn.recv_ready().await;
                let n = match conn.forward_held() {
                    Ok(f) => f.await.unwrap_or(0),
                    Err(_) => break,
                };
                if n == 0 {
                    break;
                }
            }
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        ForwardHeldEcho
    }
}

#[test]
fn forward_held_does_not_spin_on_a_half_closed_peer() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    // 16 MiB of receive buffers, more than the echo: they never run out,
    // so the receive is never parked.
    let config = config()
        .recv_buffer(256, 64 * 1024)
        .build()
        .expect("config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<ForwardHeldEcho>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");

    // Write the whole echo without reading: past what the socket buffers
    // toward us hold, the echo waits for room in this socket.
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream.write_all(&body(BODY_LEN)).expect("write the echo");
    stream.set_read_timeout(Some(START_TIMEOUT)).unwrap();
    let tcp = stream.try_clone().unwrap();
    // The echo is under way before the FIN: a FIN that arrives first drops
    // every held buffer.
    let mut got = vec![0u8; BODY_LEN];
    stream.read_exact(&mut got[..1]).expect("the echo starts");
    let n_eagain = half_close_and_pause(&tcp);
    let n = 1 + read_full(&mut stream, &mut got[1..]);

    runtime.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
    check_eagain("SendRecvBufsCoalesced", n_eagain);
    // The FIN starts a close: the forward under way finishes, and what was
    // still held for later forwards is dropped. What arrives is the echo's
    // start, byte-exact, beyond what the socket buffers held at the pause.
    eprintln!("SendRecvBufsCoalesced: {n} of {BODY_LEN} bytes echoed");
    assert!(n > 0, "nothing echoed");
    check_body(&got[..n], n);
}

// ── forward_to a socket (ForwardWrite) ──────────────────────────────────

#[cfg(has_io_uring)]
mod forward_to {
    use super::*;
    use std::net::{SocketAddr, TcpListener};
    use std::os::fd::AsFd;
    use std::sync::OnceLock;

    /// A forward passes through more buffers than a send.
    const FORWARD_LEN: usize = 32 * 1024 * 1024;

    static SINK: OnceLock<SocketAddr> = OnceLock::new();

    /// Forwards `FORWARD_LEN` bytes from the connection to a socket connected
    /// to `SINK`.
    struct ForwardToSocket;
    impl AsyncEventHandler for ForwardToSocket {
        fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
            async move {
                let sink = TcpStream::connect(SINK.get().unwrap()).expect("sink");
                sink.set_nonblocking(true).unwrap();
                let fd = ringline::SinkFd::socket(sink.as_fd());
                let r = conn.forward_to(&fd, FORWARD_LEN).await;
                eprintln!("forward_to: {r:?}");
            }
        }
        fn create_for_worker(_id: usize) -> Self {
            ForwardToSocket
        }
    }

    #[test]
    fn forward_to_does_not_spin_on_a_half_closed_sink() {
        let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        SINK.set(listener.local_addr().unwrap()).unwrap();
        let (runtime, handles) = RinglineBuilder::new(config().build().expect("config"))
            .bind("127.0.0.1:0".parse().unwrap())
            .launch::<ForwardToSocket>()
            .expect("launch");
        let addr = runtime.bound_addr().expect("bound address");

        let source = TcpStream::connect(addr).expect("connect");
        let writer = std::thread::spawn(move || {
            let mut source = source;
            source.write_all(&body(FORWARD_LEN)).unwrap();
            source
        });
        let (mut sink, _) = listener.accept().unwrap();
        let tcp = sink.try_clone().unwrap();
        let n_eagain = half_close_and_pause(&tcp);
        let mut got = vec![0u8; FORWARD_LEN];
        let n = read_full(&mut sink, &mut got);
        let _source = writer.join().unwrap();

        runtime.shutdown();
        for h in handles {
            h.join().unwrap().unwrap();
        }
        check_body(&got, n);
        check_eagain("ForwardWrite", n_eagain);
    }
}
