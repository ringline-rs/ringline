//! An established TLS connection receives only while a read is parked or a
//! forward from it runs, as a plaintext connection does, until the peer's
//! FIN or a reset arrives; from then on it receives to the end with no
//! reader. The close of one whose read half is open receives what the peer
//! left before its `Close` (RINGLINE-57). Both backends.
//!
//! - With no reader parked and no FIN, nothing is decrypted: the record and
//!   the peer's close_notify stay in the socket, and `peer_closed()` stays
//!   false until a read reaches them.
//! - After the peer's FIN, the record and close_notify ahead of it are read
//!   with no reader, and `peer_closed()` turns true on the idle connection.
//! - A reset behind a record nobody has read, with or without a FIN between
//!   them, loses no plaintext: the task reads the record, then the end.
//! - A peer that leaves records unread when the task replies and returns
//!   without reading gets the whole reply, this side's close_notify and a
//!   FIN. Without the receive before the `Close`, Linux sends an RST when a
//!   socket is closed with unread bytes, which discards the part of the reply
//!   not yet transmitted; macOS does not, so there the test passes either way.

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

/// The worker threads `launch` returns.
type Workers = Vec<std::thread::JoinHandle<Result<(), ringline::Error>>>;

/// Launch `H` on a TLS listener; returns the shutdown handle, the worker
/// handles, the certificates and the listener's address.
fn launch<H: AsyncEventHandler>() -> (Runtime, Workers, Vec<CertificateDer<'static>>, String) {
    launch_with_pool::<H>(64)
}

/// [`launch`] with a send pool of `slots` slots.
fn launch_with_pool<H: AsyncEventHandler>(
    slots: u16,
) -> (Runtime, Workers, Vec<CertificateDer<'static>>, String) {
    let (certs, key) = generate_self_signed();
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .max_connections(64)
        // One whole TLS record per slot, which the unbuffered engine needs.
        .send_pool(slots, 16448)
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

fn stop(shutdown: Runtime, handles: Workers) {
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

/// The peer sends a record and close_notify, but no FIN, while the task
/// sleeps. Nothing is decrypted and the end is not seen until the task
/// reads; then it gets the record and a clean end.
#[test]
fn with_no_reader_parked_nothing_is_decrypted() {
    let (shutdown, handles, certs, addr) = launch::<SleepThenRead>();
    let (mut tls, mut tcp) = connect(&addr, &certs);
    tls.writer().write_all(b"ping").unwrap();
    tls.send_close_notify();
    while tls.wants_write() {
        tls.write_tls(&mut tcp).unwrap();
    }
    tcp.flush().unwrap();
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

// --- After the FIN, read to the end with no reader ------------------------

static IDLE_SEEN: Mutex<Option<IdleClose>> = Mutex::new(None);

/// What `WatchIdleClose` saw.
#[derive(Clone, Debug, PartialEq)]
struct IdleClose {
    /// `peer_closed()` turned true within 5 s with no read parked.
    seen_idle: bool,
    /// `try_with_data` found plaintext before the first read.
    buffered: bool,
    data: Vec<u8>,
    end: Result<usize, ErrorKind>,
    truncated: bool,
}

struct WatchIdleClose;

impl AsyncEventHandler for WatchIdleClose {
    #[allow(clippy::manual_async_fn)]
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            let _ = conn.send(b"hi");
            let mut seen_idle = false;
            for _ in 0..500 {
                if conn.peer_closed() {
                    seen_idle = true;
                    break;
                }
                ringline::sleep(Duration::from_millis(10)).await;
            }
            let buffered = conn.try_with_data(|_| ParseResult::Consumed(0)).is_some();
            let (data, end) = read_to_end(&mut conn).await;
            *IDLE_SEEN.lock().unwrap() = Some(IdleClose {
                seen_idle,
                buffered,
                data,
                end,
                truncated: conn.eof_truncated(),
            });
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        WatchIdleClose
    }
}

/// The peer sends a record, close_notify and FIN while the task reads
/// nothing. The FIN has the runtime read to the end with no reader: the
/// record is decrypted, and `peer_closed()` turns true, cleanly, while the
/// connection is idle. This is what lets a client pool notice a server that
/// closed an idle TLS connection.
#[test]
#[cfg_attr(
    all(
        mio_unsupported_force_poll_poll,
        not(has_io_uring),
        not(uring_engine_only)
    ),
    ignore = "mio's poll selector has no ReadClosed, so the FIN is seen only when a read reaches it"
)]
fn after_the_peers_fin_an_idle_connection_reads_to_the_end() {
    let (shutdown, handles, certs, addr) = launch::<WatchIdleClose>();
    let (mut tls, mut tcp) = connect(&addr, &certs);
    tls.writer().write_all(b"ping").unwrap();
    while tls.wants_write() {
        tls.write_tls(&mut tcp).unwrap();
    }
    close_cleanly(&mut tls, &mut tcp);
    let seen = wait_recorded(&IDLE_SEEN);
    stop(shutdown, handles);
    assert_eq!(
        seen.expect("the task never finished its read"),
        IdleClose {
            seen_idle: true,
            buffered: true,
            data: b"ping".to_vec(),
            end: Ok(0),
            truncated: false,
        }
    );
}

// --- A reset behind an unread record ------------------------------------

static RESET_GO: AtomicBool = AtomicBool::new(false);
#[allow(clippy::type_complexity)]
static RESET_SEEN: Mutex<Option<(Vec<u8>, Result<usize, ErrorKind>)>> = Mutex::new(None);

/// What the task saw of its sends after the reset.
#[derive(Clone, Debug, PartialEq)]
struct ResetSends {
    /// `is_alive()` once the runtime has seen the reset.
    alive: bool,
    /// The `writable` future's result, or `None` if it was not woken within
    /// 1 s.
    writable: Option<Result<(), ErrorKind>>,
    /// A send after the first send failed.
    later: Result<(), ErrorKind>,
}
static RESET_SENDS: Mutex<Option<ResetSends>> = Mutex::new(None);

struct SleepThenReadAfterReset;

impl AsyncEventHandler for SleepThenReadAfterReset {
    #[allow(clippy::manual_async_fn)]
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            let _ = conn.send(b"hi");
            wait_for(&RESET_GO).await;
            let alive = conn.is_alive();
            // A send to the reset socket fails; its error must not replace
            // the reset the read half holds (`Executor::fail_recv` keeps the
            // first error). The second send queues behind the first, so the
            // `writable` future waits for the queue, and the failure of the
            // first must wake it.
            let _ = conn.send(b"after the reset");
            let _ = conn.send(b"queued behind it");
            // `timeout` polls the future again when its sleep fires, and the
            // future then sees the shut write half, so a missing wake shows
            // only in the time taken.
            let start = std::time::Instant::now();
            let writable = ringline::timeout(Duration::from_secs(2), conn.writable())
                .await
                .ok()
                .filter(|_| start.elapsed() < Duration::from_secs(1))
                .map(|r| r.map_err(|e| e.kind()));
            // The failed send shut the write half: a later send is refused.
            let later = conn
                .send(b"after the failure")
                .map(|_| ())
                .map_err(|e| e.kind());
            *RESET_SENDS.lock().unwrap() = Some(ResetSends {
                alive,
                writable,
                later,
            });
            let seen = read_to_end(&mut conn).await;
            *RESET_SEEN.lock().unwrap() = Some(seen);
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        SleepThenReadAfterReset
    }
}

/// The peer sends a record and resets while the task sleeps. The reset has
/// the runtime read to it with no reader, which decrypts the record; the
/// reset then ends the read half without closing the connection, so the
/// task reads the record and then the reset, also after a send that fails
/// on the reset socket. Closing there dropped the task with the plaintext
/// unread.
///
/// `is_alive()` is false once the reset is seen. The failed send wakes a
/// `writable` future waiting behind it, and shuts the write half: the
/// future and a later send fail with `BrokenPipe`.
#[test]
#[cfg_attr(
    all(
        mio_unsupported_force_poll_poll,
        not(has_io_uring),
        not(uring_engine_only)
    ),
    ignore = "mio's poll selector has no ReadClosed, so a send reports the reset and closes the connection with the record unread"
)]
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
    let sends = RESET_SENDS.lock().unwrap().clone();
    stop(shutdown, handles);
    assert_eq!(
        sends.expect("the task never finished its sends"),
        ResetSends {
            alive: false,
            writable: Some(Err(ErrorKind::BrokenPipe)),
            later: Err(ErrorKind::BrokenPipe),
        }
    );
    let (data, end) = seen.expect("the task was dropped before its read finished");
    assert_eq!(data, b"ping", "the record was lost");
    assert_eq!(end, Err(ErrorKind::ConnectionReset));
}

static FIN_RESET_GO: AtomicBool = AtomicBool::new(false);
#[allow(clippy::type_complexity)]
static FIN_RESET_SEEN: Mutex<Option<(Vec<u8>, Result<usize, ErrorKind>)>> = Mutex::new(None);

struct SleepThenReadAfterFinAndReset;

impl AsyncEventHandler for SleepThenReadAfterFinAndReset {
    #[allow(clippy::manual_async_fn)]
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            let _ = conn.send(b"hi");
            wait_for(&FIN_RESET_GO).await;
            let seen = read_to_end(&mut conn).await;
            *FIN_RESET_SEEN.lock().unwrap() = Some(seen);
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        SleepThenReadAfterFinAndReset
    }
}

/// The peer sends a record and its FIN, then resets, while the task sleeps.
/// The record decrypted after the FIN stays for the task whatever the
/// receive finds behind it (the FIN or the reset).
#[test]
fn a_reset_after_the_fin_loses_no_plaintext() {
    let (shutdown, handles, certs, addr) = launch::<SleepThenReadAfterFinAndReset>();
    let (mut tls, mut tcp) = connect(&addr, &certs);
    tls.writer().write_all(b"ping").unwrap();
    while tls.wants_write() {
        tls.write_tls(&mut tcp).unwrap();
    }
    tcp.flush().unwrap();
    tcp.shutdown(std::net::Shutdown::Write).unwrap();
    reset(tcp);
    std::thread::sleep(Duration::from_millis(100));
    FIN_RESET_GO.store(true, Ordering::Release);
    let seen = wait_recorded(&FIN_RESET_SEEN);
    stop(shutdown, handles);
    let (data, end) = seen.expect("the task was dropped before its read finished");
    assert_eq!(data, b"ping", "the record was lost");
    assert!(
        matches!(end, Ok(0) | Err(ErrorKind::ConnectionReset)),
        "{end:?}"
    );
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
/// and a FIN: no `ECONNRESET`. The FIN has the runtime read the
/// close_notify with no reader, so nothing is left unread at the close.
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

// --- Unread records, and a task that replies and returns -----------------

static REPLY_GO: AtomicBool = AtomicBool::new(false);
/// Sends of the reply that failed.
static REPLY_FAILED: Mutex<Option<String>> = Mutex::new(None);

/// The reply's length: many times the client's receive buffer, so that
/// when the task's last send has gone to the kernel most of the reply is
/// still in the server's send buffer, which an RST discards.
const REPLY_LEN: usize = 4 * 1024 * 1024;
/// Plaintext per send: one record, which fits a 16448-byte pool slot.
const REPLY_CHUNK: usize = 16 * 1024;

struct ReplyLargeWithoutReading;

impl AsyncEventHandler for ReplyLargeWithoutReading {
    #[allow(clippy::manual_async_fn)]
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            let _ = conn.send(b"hi");
            wait_for(&REPLY_GO).await;
            // The peer's record is in the socket, unread. Reply and return
            // without reading it.
            let chunk = vec![b'r'; REPLY_CHUNK];
            for _ in 0..REPLY_LEN / REPLY_CHUNK {
                if let Err(e) = conn.send(&chunk) {
                    *REPLY_FAILED.lock().unwrap() = Some(e.to_string());
                    return;
                }
            }
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        ReplyLargeWithoutReading
    }
}

/// Set `SO_RCVBUF` on `tcp`, which also stops Linux tuning it upward.
fn set_rcvbuf(tcp: &TcpStream, bytes: libc::c_int) {
    use std::os::fd::AsRawFd;
    // SAFETY: `bytes` outlives the call; the descriptor is open.
    let rc = unsafe {
        libc::setsockopt(
            tcp.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&raw const bytes).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0, "SO_RCVBUF");
}

/// The peer sends a record and no FIN; the task replies with
/// [`REPLY_LEN`] bytes and returns without reading the record. The peer
/// reads slowly, so most of the reply is still in the server's send buffer
/// when the server closes. It receives the whole reply, the server's
/// close_notify and a FIN: no `ECONNRESET` and no short reply. Without the
/// receive before the `Close`, Linux sends an RST for the unread record,
/// which discards the untransmitted part of the reply. This holds whatever
/// the close's lead: a `shutdown(SHUT_RDWR)` lead queues the FIN behind the
/// reply, and the RST still discards both.
#[test]
fn unread_records_then_a_reply_and_a_return_end_in_a_fin() {
    let (shutdown, handles, certs, addr) = launch_with_pool::<ReplyLargeWithoutReading>(512);
    let (mut tls, mut tcp) = connect(&addr, &certs);
    set_rcvbuf(&tcp, 32 * 1024);
    tls.writer().write_all(&[b'q'; 1024]).unwrap();
    while tls.wants_write() {
        tls.write_tls(&mut tcp).unwrap();
    }
    tcp.flush().unwrap();
    // Let the record reach the server's socket.
    std::thread::sleep(Duration::from_millis(50));
    REPLY_GO.store(true, Ordering::Release);

    let mut raw = vec![0u8; 16 * 1024];
    let mut plaintext = 0usize;
    let end = loop {
        // Slower than the server can send, so the server's send buffer
        // stays full until it closes.
        std::thread::sleep(Duration::from_millis(1));
        match tcp.read(&mut raw) {
            Ok(0) => break Ok(()),
            Ok(n) => {
                let mut rd = &raw[..n];
                while !rd.is_empty() {
                    tls.read_tls(&mut rd).unwrap();
                    tls.process_new_packets().expect("a valid record");
                }
                let mut buf = vec![0u8; 64 * 1024];
                loop {
                    match tls.reader().read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => plaintext += n,
                        Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                        Err(e) => panic!("reader: {e}"),
                    }
                }
            }
            Err(e) => break Err(e.kind()),
        }
    };
    let mut buf = [0u8; 1];
    let close_notify = matches!(tls.reader().read(&mut buf), Ok(0));
    let failed = REPLY_FAILED.lock().unwrap().clone();
    stop(shutdown, handles);
    assert_eq!(failed, None, "a send of the reply failed");
    assert_eq!(end, Ok(()), "the server's close was not a FIN");
    assert_eq!(plaintext, REPLY_LEN, "the reply was cut short");
    assert!(close_notify, "the server's close_notify did not arrive");
}
