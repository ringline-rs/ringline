//! End-to-end tests of the TLS handshake limit, run against a real runtime
//! on whichever backend this build has, with the limit shortened through
//! [`super::HANDSHAKE_TIMEOUT_OVERRIDE_MS`] (which exists only in this
//! crate's unit-test build). `ringline/tests/tls_handshake_timeout.rs` runs
//! the same scenarios at the real 60 s, `#[ignore]`d.

use std::future::Future;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

use crate::{
    AsyncEventHandler, ConfigBuilder, ConnCtx, ParseResult, RinglineBuilder, TlsClientConfig,
    TlsConfig,
};

/// The shortened limit every test here runs with. One value for the whole
/// test binary, set before any runtime starts, so tests running at the same
/// time cannot see each other's.
const LIMIT: Duration = Duration::from_millis(1500);

/// Serialises these tests: each measures wall-clock time against `LIMIT`.
static SERIAL: Mutex<()> = Mutex::new(());

fn setup() -> std::sync::MutexGuard<'static, ()> {
    super::HANDSHAKE_TIMEOUT_OVERRIDE_MS.store(LIMIT.as_millis() as u64, Ordering::Relaxed);
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

fn certs() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let key = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    (vec![CertificateDer::from(cert.cert)], key.into())
}

fn server_config() -> (Arc<rustls::ServerConfig>, Vec<CertificateDer<'static>>) {
    let (certs, key) = certs();
    let cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs.clone(), key)
        .unwrap();
    (Arc::new(cfg), certs)
}

fn client_config(certs: &[CertificateDer<'static>]) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    for c in certs {
        roots.add(c.clone()).unwrap();
    }
    Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

fn base_config() -> ConfigBuilder {
    ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        // No tick: only the deadline's own timer wakes an idle worker.
        .tick_timeout_us(0)
        .sq_entries(64)
        .recv_buffer(64, 4096)
        .send_pool(64, 16384)
}

fn free_addr() -> SocketAddr {
    static CLAIMED: Mutex<Option<std::collections::HashSet<u16>>> = Mutex::new(None);
    loop {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        if CLAIMED
            .lock()
            .unwrap()
            .get_or_insert_with(Default::default)
            .insert(port)
        {
            return SocketAddr::from(([127, 0, 0, 1], port));
        }
    }
}

struct Echo;

impl AsyncEventHandler for Echo {
    #[allow(clippy::manual_async_fn)]
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async move {
            loop {
                let n = conn
                    .with_data(|data| {
                        let _ = conn.send_nowait(data);
                        ParseResult::Consumed(data.len())
                    })
                    .await;
                if n == 0 {
                    break;
                }
            }
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        Echo
    }
}

type Workers = Vec<std::thread::JoinHandle<Result<(), crate::Error>>>;

/// A TLS echo server with `max_connections` slots, on one worker.
fn start_server(
    max_connections: u32,
) -> (
    SocketAddr,
    Vec<CertificateDer<'static>>,
    crate::ShutdownHandle,
    Workers,
) {
    let (cfg, certs) = server_config();
    let (addr, shutdown, handles) = start_server_with(max_connections, cfg);
    (addr, certs, shutdown, handles)
}

fn start_server_with(
    max_connections: u32,
    cfg: Arc<rustls::ServerConfig>,
) -> (SocketAddr, crate::ShutdownHandle, Workers) {
    let addr = free_addr();
    let config = base_config()
        .max_connections(max_connections)
        .tls(TlsConfig::new(cfg))
        .build()
        .unwrap();
    let (shutdown, handles) = RinglineBuilder::new(config)
        .bind(addr)
        .launch::<Echo>()
        .unwrap();
    (addr, shutdown, handles)
}

fn stop(shutdown: crate::ShutdownHandle, handles: Workers) {
    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}

/// Connect, handshake and echo one message. `Err` names what failed.
fn tls_echo(addr: SocketAddr, certs: &[CertificateDer<'static>]) -> Result<(), String> {
    let tcp = TcpStream::connect(addr).map_err(|e| format!("connect: {e}"))?;
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let conn = rustls::ClientConnection::new(
        client_config(certs),
        ServerName::try_from("localhost").unwrap(),
    )
    .unwrap();
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    tls.write_all(b"ping").map_err(|e| format!("write: {e}"))?;
    let mut buf = [0u8; 4];
    tls.read_exact(&mut buf).map_err(|e| format!("read: {e}"))?;
    if &buf != b"ping" {
        return Err(format!("echo mismatch: {buf:?}"));
    }
    Ok(())
}

/// Whether the server has closed `stream`: a read returns EOF or an error
/// rather than timing out. On macOS, setting the timeout on a connection the
/// server has closed can itself fail with `EINVAL`.
fn closed_by_server(stream: &mut TcpStream, wait: Duration) -> bool {
    match stream.set_read_timeout(Some(wait)) {
        Ok(()) => {}
        Err(e) if cfg!(target_os = "macos") && e.raw_os_error() == Some(libc::EINVAL) => {
            return true;
        }
        Err(e) => panic!("set_read_timeout: {e}"),
    }
    let mut buf = [0u8; 64];
    match stream.read(&mut buf) {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) => !matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ),
    }
}

/// Wait for `stream` to be closed by the server, up to `budget`; return when.
fn wait_closed(stream: &mut TcpStream, budget: Duration) -> Option<Instant> {
    let end = Instant::now() + budget;
    while Instant::now() < end {
        if closed_by_server(stream, Duration::from_millis(50)) {
            return Some(Instant::now());
        }
    }
    None
}

#[test]
fn silent_clients_give_their_slots_back_at_the_limit() {
    let _g = setup();
    let (addr, certs, shutdown, handles) = start_server(4);

    let start = Instant::now();
    let mut silent: Vec<TcpStream> = (0..4).map(|_| TcpStream::connect(addr).unwrap()).collect();
    // Let the acceptor hand all four to the worker.
    std::thread::sleep(Duration::from_millis(200));

    // Within the limit the four hold every slot: a fifth is turned away.
    assert!(
        tls_echo(addr, &certs).is_err(),
        "a fifth client was served while four silent ones held every slot"
    );
    for s in &mut silent {
        assert!(
            !closed_by_server(s, Duration::from_millis(10)),
            "a silent client was closed before the limit"
        );
    }

    // Past the limit the slots are free again: a fifth client is served.
    std::thread::sleep((start + LIMIT + LIMIT / 5).saturating_duration_since(Instant::now()));
    tls_echo(addr, &certs).expect("a client after the limit is served");

    // And the four silent ones were closed, not before the limit.
    for s in &mut silent {
        let at = wait_closed(s, LIMIT * 3).expect("a silent client was never closed");
        let after = at - start;
        assert!(
            after >= LIMIT - Duration::from_millis(100) && after < LIMIT * 2,
            "closed after {after:?}, expected about {LIMIT:?}"
        );
    }
    stop(shutdown, handles);
}

#[test]
fn a_trickling_client_is_cut_off_at_the_limit() {
    let _g = setup();
    let (addr, _certs, shutdown, handles) = start_server(4);

    let mut s = TcpStream::connect(addr).unwrap();
    let start = Instant::now();
    // A handshake record header announcing 16 KiB, then a byte at a time:
    // the server always has more to wait for, and progress must not move
    // the deadline.
    s.write_all(&[0x16, 0x03, 0x01, 0x40, 0x00]).unwrap();
    let mut closed_at = None;
    while start.elapsed() < LIMIT * 3 {
        if s.write_all(&[0x01]).is_err() || closed_by_server(&mut s, LIMIT / 10) {
            closed_at = Some(start.elapsed());
            break;
        }
    }
    let after = closed_at.expect("a trickling client was never cut off");
    assert!(
        after >= LIMIT - Duration::from_millis(100) && after < LIMIT * 2,
        "cut off after {after:?}, expected about {LIMIT:?}"
    );
    stop(shutdown, handles);
}

/// Connect to `addr` with a small receive buffer and small segments, so that
/// the peer's send buffer holds little.
fn connect_with_little_room(addr: SocketAddr) -> TcpStream {
    use std::os::fd::FromRawFd;
    let SocketAddr::V4(v4) = addr else {
        panic!("IPv4 address expected")
    };
    // Safety: plain socket calls on a descriptor this function owns.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
        assert!(fd >= 0);
        let stream = TcpStream::from_raw_fd(fd);
        for (level, name, value) in [
            (libc::SOL_SOCKET, libc::SO_RCVBUF, 1i32),
            (libc::IPPROTO_TCP, libc::TCP_MAXSEG, 88),
        ] {
            libc::setsockopt(fd, level, name, (&raw const value).cast(), 4);
        }
        let mut sa: libc::sockaddr_in = std::mem::zeroed();
        sa.sin_family = libc::AF_INET as libc::sa_family_t;
        sa.sin_port = v4.port().to_be();
        sa.sin_addr.s_addr = u32::from_ne_bytes(v4.ip().octets());
        let len = std::mem::size_of_val(&sa) as libc::socklen_t;
        assert_eq!(libc::connect(fd, (&raw const sa).cast(), len), 0);
        stream
    }
}

/// A client that asks for a handshake and never reads leaves most of a large
/// server flight unsent. The close at the limit does not wait for it.
#[test]
fn a_client_that_never_reads_gives_its_slot_back_at_the_limit() {
    let _g = setup();
    // One certificate of about 50 kB, sent four times over.
    let names = std::iter::once("localhost".to_string())
        .chain((0..2000).map(|i| format!("host{i:08}.example.com")))
        .collect::<Vec<_>>();
    let cert = rcgen::generate_simple_self_signed(names).unwrap();
    let key = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    let chain = vec![CertificateDer::from(cert.cert); 4];
    let cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(chain.clone(), key.into())
        .unwrap();
    let (addr, shutdown, handles) = start_server_with(1, Arc::new(cfg));

    let mut stuck = connect_with_little_room(addr);
    let mut hello = rustls::ClientConnection::new(
        client_config(&chain[..1]),
        ServerName::try_from("localhost").unwrap(),
    )
    .unwrap();
    while hello.wants_write() {
        hello.write_tls(&mut stuck).unwrap();
    }

    std::thread::sleep(LIMIT + LIMIT / 5);
    let mut next = TcpStream::connect(addr).unwrap();
    assert!(
        !closed_by_server(&mut next, LIMIT / 5),
        "a client that never read still held the only slot after the limit"
    );
    drop(stuck);
    stop(shutdown, handles);
}

#[test]
fn a_completed_handshake_outlives_the_limit() {
    let _g = setup();
    let (addr, certs, shutdown, handles) = start_server(4);

    let tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let conn = rustls::ClientConnection::new(
        client_config(&certs),
        ServerName::try_from("localhost").unwrap(),
    )
    .unwrap();
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    tls.write_all(b"one").unwrap();
    let mut buf = [0u8; 3];
    tls.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"one");

    std::thread::sleep(LIMIT * 2);

    tls.write_all(b"two").unwrap();
    tls.read_exact(&mut buf)
        .expect("a connection whose handshake completed was closed at the limit");
    assert_eq!(&buf, b"two");
    stop(shutdown, handles);
}

#[test]
fn an_old_deadline_does_not_close_the_slots_next_occupant() {
    let _g = setup();
    // One slot, so the second client reuses the first one's.
    let (addr, _certs, shutdown, handles) = start_server(1);

    let start = Instant::now();
    let first = TcpStream::connect(addr).unwrap();
    std::thread::sleep(LIMIT * 6 / 10);
    drop(first);
    // Let the server see the first leave and free the slot.
    std::thread::sleep(LIMIT / 10);
    let mut second = TcpStream::connect(addr).unwrap();
    let second_start = Instant::now();

    // Past the first client's deadline the second is still open...
    let past_first = start + LIMIT + LIMIT / 5;
    std::thread::sleep(past_first.saturating_duration_since(Instant::now()));
    assert!(
        !closed_by_server(&mut second, Duration::from_millis(10)),
        "the first client's deadline closed the second"
    );
    // ...and is closed at its own.
    let at = wait_closed(&mut second, LIMIT * 3).expect("the second client was never closed");
    assert!(
        at - second_start >= LIMIT - Duration::from_millis(100),
        "the second client was closed after {:?}, before its own limit",
        at - second_start
    );
    stop(shutdown, handles);
}

static CONNECT_RESULT: Mutex<Option<(String, Duration)>> = Mutex::new(None);
static CONNECT_TARGET: Mutex<Option<(SocketAddr, Option<u64>)>> = Mutex::new(None);

struct Connector;

impl AsyncEventHandler for Connector {
    #[allow(clippy::manual_async_fn)]
    fn on_accept(&self, _conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async {}
    }

    fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        let (addr, timeout_ms) = CONNECT_TARGET.lock().unwrap().expect("target set");
        Some(Box::pin(async move {
            let start = Instant::now();
            let fut = match timeout_ms {
                Some(ms) => crate::connect_tls_with_timeout(addr, "localhost", ms),
                None => crate::connect_tls(addr, "localhost"),
            };
            let outcome = match fut {
                Ok(f) => match f.await {
                    Ok(_) => "connected".to_string(),
                    Err(e) => format!("{:?}", e.kind()),
                },
                Err(e) => format!("submit: {e}"),
            };
            *CONNECT_RESULT.lock().unwrap() = Some((outcome, start.elapsed()));
            let _ = crate::request_shutdown();
        }))
    }

    fn create_for_worker(_id: usize) -> Self {
        Connector
    }
}

/// `connect_tls` (with `timeout_ms`, if given) to a server that accepts and
/// never writes; returns the outcome and how long it took.
fn connect_to_silent_server(timeout_ms: Option<u64>) -> (String, Duration) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let holder = std::thread::spawn(move || {
        // Hold the accepted socket open, silent, until the client leaves.
        let (mut s, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        while matches!(s.read(&mut buf), Ok(n) if n > 0) {}
    });
    *CONNECT_TARGET.lock().unwrap() = Some((addr, timeout_ms));
    *CONNECT_RESULT.lock().unwrap() = None;

    let (_, certs) = server_config();
    let config = base_config()
        .max_connections(4)
        .tls_client(TlsClientConfig::new(client_config(&certs)))
        .build()
        .unwrap();
    let (shutdown, handles) = RinglineBuilder::new(config).launch::<Connector>().unwrap();
    // Fail, rather than hang, when the connect never ends.
    let give_up = Instant::now() + LIMIT * 4;
    while CONNECT_RESULT.lock().unwrap().is_none() && Instant::now() < give_up {
        std::thread::sleep(Duration::from_millis(20));
    }
    stop(shutdown, handles);
    holder.join().unwrap();
    CONNECT_RESULT
        .lock()
        .unwrap()
        .take()
        .unwrap_or_else(|| ("still pending".to_string(), LIMIT * 4))
}

#[test]
fn connect_tls_to_a_silent_server_times_out() {
    let _g = setup();
    let (outcome, took) = connect_to_silent_server(None);
    assert_eq!(outcome, "TimedOut");
    assert!(
        took >= LIMIT - Duration::from_millis(100) && took < LIMIT * 2,
        "timed out after {took:?}, expected about {LIMIT:?}"
    );
}

#[test]
fn a_shorter_connect_timeout_bounds_the_handshake() {
    let _g = setup();
    let (outcome, took) = connect_to_silent_server(Some(200));
    assert_eq!(outcome, "TimedOut");
    assert!(
        took < LIMIT / 2,
        "timed out after {took:?}: the 200 ms connect timeout did not bound the handshake"
    );
}
