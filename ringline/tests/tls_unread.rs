//! An established TLS connection receives only while a read is parked or a
//! forward from it runs, as a plaintext connection does, and the close of
//! one whose read half is open receives what the peer left before its
//! `Close` (RINGLINE-57). Both backends.
//!
//! - With no reader parked, nothing is decrypted: the record, the peer's
//!   close_notify and its FIN stay in the socket, and `peer_closed()` stays
//!   false until a read reaches them.
//! - A reset behind a record nobody has read loses no plaintext: the task
//!   reads the record, then the reset.
//! - A peer that sends close_notify and FIN to a task that returns without
//!   reading gets this side's close_notify and a FIN. Without the receive
//!   before the `Close`, Linux's `tcp_close` sends an RST for the unread
//!   bytes; macOS does not, so there the test passes either way.

mod common;

use std::future::Future;
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ringline::{
    AsyncEventHandler, ConfigBuilder, Connection, ParseResult, RinglineBuilder, Runtime, TlsConfig,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

fn generate_self_signed() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let key = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    (vec![CertificateDer::from(cert.cert)], key.into())
}

fn client_tls_config(certs: &[CertificateDer<'static>]) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in certs {
        roots.add(cert.clone()).unwrap();
    }
    rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth()
        .into()
}

/// Launch `H` on a TLS listener; returns the shutdown handle, the worker
/// handles, the certificates and the listener's address.
fn launch<H: AsyncEventHandler>() -> (
    Runtime,
    Vec<std::thread::JoinHandle<Result<(), ringline::Error>>>,
    Vec<CertificateDer<'static>>,
    String,
) {
    let (certs, key) = generate_self_signed();
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .max_connections(64)
        // One whole TLS record per slot, which the unbuffered engine needs.
        .send_pool(64, 16448)
        .tls(
            TlsConfig::builder()
                .cert(certs.clone(), key)
                .build()
                .unwrap(),
        )
        .build()
        .expect("valid config");
    let (shutdown, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<H>()
        .expect("launch failed");
    let addr = shutdown.bound_addr().expect("bound address").to_string();
    (shutdown, handles, certs, addr)
}

/// Connect, complete the handshake, and read the server's `hi`, which it
/// sends once its task runs.
fn connect(addr: &str, certs: &[CertificateDer<'static>]) -> (rustls::ClientConnection, TcpStream) {
    let server_name: ServerName<'_> = "localhost".try_into().unwrap();
    let mut tls = rustls::ClientConnection::new(client_tls_config(certs), server_name).unwrap();
    let mut tcp = TcpStream::connect(addr).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    tcp.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    {
        let mut stream = rustls::Stream::new(&mut tls, &mut tcp);
        let mut buf = [0u8; 2];
        stream.read_exact(&mut buf).expect("the server's hi");
        assert_eq!(&buf, b"hi");
    }
    (tls, tcp)
}

/// Write the client's close_notify and FIN.
fn close_cleanly(tls: &mut rustls::ClientConnection, tcp: &mut TcpStream) {
    tls.send_close_notify();
    while tls.wants_write() {
        tls.write_tls(tcp).unwrap();
    }
    tcp.flush().unwrap();
    tcp.shutdown(std::net::Shutdown::Write).unwrap();
}

/// Reset the stream: `SO_LINGER {on, 0}`, then close.
fn reset(tcp: TcpStream) {
    use std::os::fd::AsRawFd;
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: `linger` outlives the call; the descriptor is open.
    let rc = unsafe {
        libc::setsockopt(
            tcp.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            (&raw const linger).cast(),
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0, "SO_LINGER");
    drop(tcp);
}

/// Park the task on timers until `flag` is set.
async fn wait_for(flag: &AtomicBool) {
    while !flag.load(Ordering::Acquire) {
        ringline::sleep(Duration::from_millis(5)).await;
    }
}

/// Wait, at most 5 s, for `slot` to be filled.
fn wait_recorded<T: Clone>(slot: &Mutex<Option<T>>) -> Option<T> {
    for _ in 0..500 {
        if let Some(v) = slot.lock().unwrap().clone() {
            return Some(v);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    None
}

fn stop(shutdown: Runtime, handles: Vec<std::thread::JoinHandle<Result<(), ringline::Error>>>) {
    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}

/// Read the whole connection as one `with_data_result` reader would: the
/// bytes, then how it ended.
async fn read_to_end(conn: &mut Connection) -> (Vec<u8>, Result<usize, ErrorKind>) {
    let mut data = Vec::new();
    loop {
        let result = conn
            .with_data_result(|d| {
                data.extend_from_slice(d);
                ParseResult::Consumed(d.len())
            })
            .await;
        match result {
            Ok(0) => return (data, Ok(0)),
            Ok(_) => {}
            Err(e) => return (data, Err(e.kind())),
        }
    }
}

// --- No reader, nothing decrypted ---------------------------------------

static UNREAD_GO: AtomicBool = AtomicBool::new(false);
/// `(try_with_data found bytes, peer_closed)` before the first read, then
/// what the read returned.
#[allow(clippy::type_complexity)]
static UNREAD_SEEN: Mutex<Option<(bool, bool, Vec<u8>, Result<usize, ErrorKind>)>> =
    Mutex::new(None);

struct SleepThenRead;

impl AsyncEventHandler for SleepThenRead {
    #[allow(clippy::manual_async_fn)]
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            let _ = conn.send(b"hi");
            wait_for(&UNREAD_GO).await;
            let buffered = conn.try_with_data(|_| ParseResult::Consumed(0)).is_some();
            let closed = conn.peer_closed();
            let (data, end) = read_to_end(&mut conn).await;
            *UNREAD_SEEN.lock().unwrap() = Some((buffered, closed, data, end));
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        SleepThenRead
    }
}

/// The peer sends a record, close_notify and FIN while the task sleeps.
/// Nothing is decrypted and the end is not seen until the task reads; then
/// it gets the record and a clean end.
#[test]
fn with_no_reader_parked_nothing_is_decrypted() {
    let (shutdown, handles, certs, addr) = launch::<SleepThenRead>();
    let (mut tls, mut tcp) = connect(&addr, &certs);
    tls.writer().write_all(b"ping").unwrap();
    while tls.wants_write() {
        tls.write_tls(&mut tcp).unwrap();
    }
    close_cleanly(&mut tls, &mut tcp);
    // Let the bytes land, and the server's loop see them.
    std::thread::sleep(Duration::from_millis(100));
    UNREAD_GO.store(true, Ordering::Release);
    let seen = wait_recorded(&UNREAD_SEEN);
    stop(shutdown, handles);
    let (buffered, closed, data, end) = seen.expect("the task never finished its read");
    assert!(!buffered, "plaintext was decrypted with no reader parked");
    assert!(!closed, "the peer's end was read with no reader parked");
    assert_eq!(data, b"ping");
    assert_eq!(end, Ok(0));
}

// --- A reset behind an unread record ------------------------------------

static RESET_GO: AtomicBool = AtomicBool::new(false);
#[allow(clippy::type_complexity)]
static RESET_SEEN: Mutex<Option<(Vec<u8>, Result<usize, ErrorKind>)>> = Mutex::new(None);

struct SleepThenReadAfterReset;

impl AsyncEventHandler for SleepThenReadAfterReset {
    #[allow(clippy::manual_async_fn)]
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            let _ = conn.send(b"hi");
            wait_for(&RESET_GO).await;
            let seen = read_to_end(&mut conn).await;
            *RESET_SEEN.lock().unwrap() = Some(seen);
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        SleepThenReadAfterReset
    }
}

/// The peer sends a record and resets while the task sleeps. The task then
/// reads the record and the reset; before RINGLINE-57 the runtime decrypted
/// the record, read the reset, and dropped the task with the plaintext
/// unread (on io_uring once the hangup poll fired, on mio at once).
#[test]
fn a_reset_behind_an_unread_record_loses_no_plaintext() {
    let (shutdown, handles, certs, addr) = launch::<SleepThenReadAfterReset>();
    let (mut tls, mut tcp) = connect(&addr, &certs);
    tls.writer().write_all(b"ping").unwrap();
    while tls.wants_write() {
        tls.write_tls(&mut tcp).unwrap();
    }
    tcp.flush().unwrap();
    std::thread::sleep(Duration::from_millis(50));
    reset(tcp);
    std::thread::sleep(Duration::from_millis(100));
    RESET_GO.store(true, Ordering::Release);
    let seen = wait_recorded(&RESET_SEEN);
    stop(shutdown, handles);
    let (data, end) = seen.expect("the task was dropped before its read finished");
    assert_eq!(data, b"ping", "the record was lost");
    assert_eq!(end, Err(ErrorKind::ConnectionReset));
}

// --- A clean peer close, and a task that returns without reading ---------

static RETURN_GO: AtomicBool = AtomicBool::new(false);

struct ReturnWithoutReading;

impl AsyncEventHandler for ReturnWithoutReading {
    #[allow(clippy::manual_async_fn)]
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            let _ = conn.send(b"hi");
            wait_for(&RETURN_GO).await;
            // A reply the peer must receive whole, then the task returns
            // without reading the peer's close_notify and FIN.
            let _ = conn.send(b"bye");
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        ReturnWithoutReading
    }
}

/// The peer sends close_notify and FIN; the task replies and returns
/// without reading. The peer receives the reply, this side's close_notify
/// and a FIN: no `ECONNRESET`.
#[test]
fn a_clean_peer_close_then_a_return_without_reading_ends_in_a_fin() {
    let (shutdown, handles, certs, addr) = launch::<ReturnWithoutReading>();
    let (mut tls, mut tcp) = connect(&addr, &certs);
    close_cleanly(&mut tls, &mut tcp);
    // Let the close_notify and FIN reach the server's socket.
    std::thread::sleep(Duration::from_millis(100));
    RETURN_GO.store(true, Ordering::Release);

    let mut raw = [0u8; 4096];
    let mut plaintext = Vec::new();
    let end = loop {
        match tcp.read(&mut raw) {
            Ok(0) => break Ok(()),
            Ok(n) => {
                tls.read_tls(&mut &raw[..n]).unwrap();
                tls.process_new_packets().expect("a valid record");
                let mut buf = [0u8; 64];
                loop {
                    match tls.reader().read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => plaintext.extend_from_slice(&buf[..n]),
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(e) => panic!("reader: {e}"),
                    }
                }
            }
            Err(e) => break Err(e.kind()),
        }
    };
    // rustls reports `Ok(0)` from `reader()` once the close_notify is in.
    let mut buf = [0u8; 1];
    let close_notify = matches!(tls.reader().read(&mut buf), Ok(0));
    stop(shutdown, handles);
    assert_eq!(end, Ok(()), "the server's close was not a FIN");
    assert_eq!(plaintext, b"bye", "the reply was cut short");
    assert!(close_notify, "the server's close_notify did not arrive");
}
