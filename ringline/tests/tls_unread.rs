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
    launch_with::<H>(slots, 64)
}

/// [`launch_with_pool`] with `max_connections` connection slots.
fn launch_with<H: AsyncEventHandler>(
    slots: u16,
    max_connections: u32,
) -> (Runtime, Workers, Vec<CertificateDer<'static>>, String) {
    let (certs, key) = generate_self_signed();
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .max_connections(max_connections)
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

// --- A reset after the peer's end, reported by a send --------------------

/// The plaintext the peer sends before its end: long enough that a reader
/// taking one byte per call has some left when the end is seen.
const AFTER_END_LEN: usize = 1000;

/// What a task saw when a send reported a reset that arrived after the
/// peer's end.
#[derive(Clone, Debug, PartialEq)]
struct ResetAfterEnd {
    /// Plaintext bytes the task had read when it saw the end.
    read_before_end: usize,
    /// `is_alive()` and `peer_closed()` after the send failed.
    alive: bool,
    peer_closed: bool,
    /// The `writable` future's result, or `None` if it was not woken within
    /// 1 s.
    writable: Option<Result<(), ErrorKind>>,
    /// A send after the first send failed.
    later: Result<(), ErrorKind>,
    /// How many plaintext bytes the task read in all, all of them `p`, and
    /// how the read ended.
    data_len: usize,
    all_p: bool,
    end: Result<usize, ErrorKind>,
    truncated: bool,
}

/// The task's half of the reset-after-end tests. It reaches the peer's end
/// without reading all of the plaintext, sets `end_seen`, and waits for
/// `go`, which the test sets once it has reset the stream. Then it sends,
/// which reports the reset, and reads the rest.
///
/// With `read_one_at_a_time`, the task reads one byte per call until
/// `peer_closed()`, which a close_notify without a FIN needs; otherwise it
/// reads nothing and waits for `peer_closed()`, which a FIN gives on an idle
/// connection.
async fn reset_after_end(
    mut conn: Connection,
    read_one_at_a_time: bool,
    end_seen: &AtomicBool,
    go: &AtomicBool,
    out: &Mutex<Option<ResetAfterEnd>>,
) {
    let _ = conn.send(b"hi");
    let mut data = Vec::new();
    for _ in 0..500 {
        if conn.peer_closed() {
            break;
        }
        if read_one_at_a_time {
            let _ = conn
                .with_data(|d| {
                    data.push(d[0]);
                    ParseResult::Consumed(1)
                })
                .await;
        } else {
            ringline::sleep(Duration::from_millis(10)).await;
        }
    }
    let read_before_end = data.len();
    end_seen.store(true, Ordering::Release);
    wait_for(go).await;
    // The first send fails on the reset socket; the second queues behind it,
    // so `writable` waits for the queue and the failure must wake it.
    let _ = conn.send(b"after the reset");
    let _ = conn.send(b"queued behind it");
    let start = std::time::Instant::now();
    let writable = ringline::timeout(Duration::from_secs(2), conn.writable())
        .await
        .ok()
        .filter(|_| start.elapsed() < Duration::from_secs(1))
        .map(|r| r.map_err(|e| e.kind()));
    let later = conn
        .send(b"after the failure")
        .map(|_| ())
        .map_err(|e| e.kind());
    let alive = conn.is_alive();
    let peer_closed = conn.peer_closed();
    // Without the fix the failed send closes the connection; give the close
    // time to complete, so that reading now finds whatever it left.
    ringline::sleep(Duration::from_millis(200)).await;
    let (rest, end) = read_to_end(&mut conn).await;
    data.extend_from_slice(&rest);
    *out.lock().unwrap() = Some(ResetAfterEnd {
        read_before_end,
        alive,
        peer_closed,
        writable,
        later,
        data_len: data.len(),
        all_p: data.iter().all(|&b| b == b'p'),
        end,
        truncated: conn.eof_truncated(),
    });
}

/// The client's side: send [`AFTER_END_LEN`] bytes of plaintext and its end
/// (close_notify without a FIN, or a FIN without a close_notify), wait for
/// the task to see the end, reset, and let the task send.
fn send_end_then_reset(
    addr: &str,
    certs: &[CertificateDer<'static>],
    close_notify: bool,
    end_seen: &AtomicBool,
    go: &AtomicBool,
) {
    let (mut tls, mut tcp) = connect(addr, certs);
    tls.writer().write_all(&[b'p'; AFTER_END_LEN]).unwrap();
    if close_notify {
        tls.send_close_notify();
    }
    // One write, so the end arrives with the plaintext.
    let mut flight = Vec::new();
    while tls.wants_write() {
        tls.write_tls(&mut flight).unwrap();
    }
    tcp.write_all(&flight).unwrap();
    tcp.flush().unwrap();
    if !close_notify {
        tcp.shutdown(std::net::Shutdown::Write).unwrap();
    }
    for _ in 0..500 {
        if end_seen.load(Ordering::Acquire) {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    reset(tcp);
    // Let the reset reach the server's socket before the task sends.
    std::thread::sleep(Duration::from_millis(100));
    go.store(true, Ordering::Release);
}

/// What both reset-after-end tests expect; `truncated` is whether the end
/// was a FIN without a close_notify.
fn assert_reset_after_end(seen: Option<ResetAfterEnd>, truncated: bool) {
    let seen = seen.expect("the task was dropped before its read finished");
    assert!(
        seen.read_before_end < AFTER_END_LEN,
        "the task read everything before the end: the test did not test"
    );
    assert_eq!(
        seen,
        ResetAfterEnd {
            read_before_end: seen.read_before_end,
            alive: false,
            peer_closed: true,
            writable: Some(Err(ErrorKind::BrokenPipe)),
            later: Err(ErrorKind::BrokenPipe),
            data_len: AFTER_END_LEN,
            all_p: true,
            end: Ok(0),
            truncated,
        }
    );
}

static FIN_THEN_RESET_END: AtomicBool = AtomicBool::new(false);
static FIN_THEN_RESET_GO: AtomicBool = AtomicBool::new(false);
static FIN_THEN_RESET_SEEN: Mutex<Option<ResetAfterEnd>> = Mutex::new(None);

struct ResetAfterFin;

impl AsyncEventHandler for ResetAfterFin {
    #[allow(clippy::manual_async_fn)]
    fn on_accept(&self, conn: Connection) -> impl Future<Output = ()> + 'static {
        reset_after_end(
            conn,
            false,
            &FIN_THEN_RESET_END,
            &FIN_THEN_RESET_GO,
            &FIN_THEN_RESET_SEEN,
        )
    }

    fn create_for_worker(_id: usize) -> Self {
        ResetAfterFin
    }
}

/// The peer sends plaintext and its FIN; the runtime reads them with no
/// reader. The peer then resets, and nothing reports it until the task's
/// send fails. The plaintext stays readable: the task reads all of it and
/// then the end it already had, `0`, truncated since no close_notify came.
/// The failed send shuts the write half and wakes `writable`; `is_alive()`
/// is false. Closing there dropped the task with the plaintext unread
/// (RINGLINE-60).
#[test]
#[cfg_attr(
    all(
        mio_unsupported_force_poll_poll,
        not(has_io_uring),
        not(uring_engine_only)
    ),
    ignore = "mio's poll selector has no ReadClosed, so the FIN is seen only when a read reaches it"
)]
fn a_reset_after_the_fin_reported_by_a_send_loses_no_plaintext() {
    let (shutdown, handles, certs, addr) = launch::<ResetAfterFin>();
    send_end_then_reset(
        &addr,
        &certs,
        false,
        &FIN_THEN_RESET_END,
        &FIN_THEN_RESET_GO,
    );
    let seen = wait_recorded(&FIN_THEN_RESET_SEEN);
    stop(shutdown, handles);
    assert_reset_after_end(seen, true);
}

static NOTIFY_THEN_RESET_END: AtomicBool = AtomicBool::new(false);
static NOTIFY_THEN_RESET_GO: AtomicBool = AtomicBool::new(false);
static NOTIFY_THEN_RESET_SEEN: Mutex<Option<ResetAfterEnd>> = Mutex::new(None);

struct ResetAfterCloseNotify;

impl AsyncEventHandler for ResetAfterCloseNotify {
    #[allow(clippy::manual_async_fn)]
    fn on_accept(&self, conn: Connection) -> impl Future<Output = ()> + 'static {
        reset_after_end(
            conn,
            true,
            &NOTIFY_THEN_RESET_END,
            &NOTIFY_THEN_RESET_GO,
            &NOTIFY_THEN_RESET_SEEN,
        )
    }

    fn create_for_worker(_id: usize) -> Self {
        ResetAfterCloseNotify
    }
}

/// The peer sends plaintext and close_notify, without a FIN, and the task's
/// first read decrypts both. The peer then resets, and nothing reports it
/// until the task's send fails. The plaintext the task had not read stays
/// readable, then the clean end, `0`. Closing there dropped the task with
/// the plaintext unread (RINGLINE-60).
#[test]
fn a_reset_after_close_notify_reported_by_a_send_loses_no_plaintext() {
    let (shutdown, handles, certs, addr) = launch::<ResetAfterCloseNotify>();
    send_end_then_reset(
        &addr,
        &certs,
        true,
        &NOTIFY_THEN_RESET_END,
        &NOTIFY_THEN_RESET_GO,
    );
    let seen = wait_recorded(&NOTIFY_THEN_RESET_SEEN);
    stop(shutdown, handles);
    assert_reset_after_end(seen, false);
}

// --- The slot of a connection kept open after a failed send -------------

/// Whether a new TLS client completes a handshake and gets the server's `hi`
/// within `within`. A connection that arrives while the table is full is
/// dropped, so each attempt has its own short timeout and failures retry.
fn served_within(addr: &str, certs: &[CertificateDer<'static>], within: Duration) -> bool {
    let deadline = std::time::Instant::now() + within;
    while std::time::Instant::now() < deadline {
        let server_name: ServerName<'_> = "localhost".try_into().unwrap();
        let mut tls = rustls::ClientConnection::new(client_tls_config(certs), server_name).unwrap();
        let Ok(mut tcp) = TcpStream::connect(addr) else {
            continue;
        };
        tcp.set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        tcp.set_write_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let mut buf = [0u8; 2];
        let got = rustls::Stream::new(&mut tls, &mut tcp).read_exact(&mut buf);
        if got.is_ok() && &buf == b"hi" {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

/// With one connection slot: the first client ends and resets as in the
/// reset-after-end tests, the task's send fails and the task returns. A second
/// client must then be served. Two paths close the connection when the task
/// returns: the event loop closes a finished task's connection, and dropping
/// the `Connection` releases its half. Removing either one alone does not
/// fail these tests; a task that drops the connection and keeps running is
/// not covered.
fn slot_returns_after_a_failed_send(
    close_notify: bool,
    end_seen: &AtomicBool,
    go: &AtomicBool,
    seen: &Mutex<Option<ResetAfterEnd>>,
    launch_one: fn() -> (Runtime, Workers, Vec<CertificateDer<'static>>, String),
) {
    let (shutdown, handles, certs, addr) = launch_one();
    send_end_then_reset(&addr, &certs, close_notify, end_seen, go);
    let first = wait_recorded(seen);
    let served = served_within(&addr, &certs, Duration::from_secs(3));
    stop(shutdown, handles);
    // The connection was in the failed-after-end state when the task ended.
    assert_reset_after_end(first, !close_notify);
    assert!(
        served,
        "the slot was still held 3 s after the task returned"
    );
}

static SLOT_FIN_END: AtomicBool = AtomicBool::new(false);
static SLOT_FIN_GO: AtomicBool = AtomicBool::new(false);
static SLOT_FIN_SEEN: Mutex<Option<ResetAfterEnd>> = Mutex::new(None);

struct SlotAfterFin;

impl AsyncEventHandler for SlotAfterFin {
    #[allow(clippy::manual_async_fn)]
    fn on_accept(&self, conn: Connection) -> impl Future<Output = ()> + 'static {
        reset_after_end(conn, false, &SLOT_FIN_END, &SLOT_FIN_GO, &SLOT_FIN_SEEN)
    }

    fn create_for_worker(_id: usize) -> Self {
        SlotAfterFin
    }
}

/// The FIN case: when the task returns, a connection that a failed send kept
/// open frees its slot (RINGLINE-63).
#[test]
#[cfg_attr(
    all(
        mio_unsupported_force_poll_poll,
        not(has_io_uring),
        not(uring_engine_only)
    ),
    ignore = "mio's poll selector has no ReadClosed, so the FIN is seen only when a read reaches it"
)]
fn the_slot_returns_when_the_task_returns_after_a_failed_send_after_a_fin() {
    slot_returns_after_a_failed_send(
        false,
        &SLOT_FIN_END,
        &SLOT_FIN_GO,
        &SLOT_FIN_SEEN,
        launch_one_slot::<SlotAfterFin>,
    );
}

static SLOT_NOTIFY_END: AtomicBool = AtomicBool::new(false);
static SLOT_NOTIFY_GO: AtomicBool = AtomicBool::new(false);
static SLOT_NOTIFY_SEEN: Mutex<Option<ResetAfterEnd>> = Mutex::new(None);

struct SlotAfterCloseNotify;

impl AsyncEventHandler for SlotAfterCloseNotify {
    #[allow(clippy::manual_async_fn)]
    fn on_accept(&self, conn: Connection) -> impl Future<Output = ()> + 'static {
        reset_after_end(
            conn,
            true,
            &SLOT_NOTIFY_END,
            &SLOT_NOTIFY_GO,
            &SLOT_NOTIFY_SEEN,
        )
    }

    fn create_for_worker(_id: usize) -> Self {
        SlotAfterCloseNotify
    }
}

/// The close_notify case of the same check.
#[test]
fn the_slot_returns_when_the_task_returns_after_a_failed_send_after_close_notify() {
    slot_returns_after_a_failed_send(
        true,
        &SLOT_NOTIFY_END,
        &SLOT_NOTIFY_GO,
        &SLOT_NOTIFY_SEEN,
        launch_one_slot::<SlotAfterCloseNotify>,
    );
}

fn launch_one_slot<H: AsyncEventHandler>()
-> (Runtime, Workers, Vec<CertificateDer<'static>>, String) {
    launch_with::<H>(64, 1)
}

// --- A reset behind an unread record, with a read parked -----------------

/// What a task with a read parked saw of a reset behind a record its parser
/// had not taken.
#[derive(Clone, Debug, PartialEq)]
struct ParkedReset {
    /// The parked read's result.
    parked: Result<usize, ErrorKind>,
    /// `is_alive()`, `peer_closed()`, and whether the task still held the
    /// connection's slot (`peer_addr()` is `Some`), after the parked read.
    alive: bool,
    peer_closed: bool,
    open: bool,
    /// Every plaintext byte the task read, and how reading to the end then
    /// ended.
    data: Vec<u8>,
    end: Result<usize, ErrorKind>,
}

static PARKED_RESET_SEEN: Mutex<Option<ParkedReset>> = Mutex::new(None);
/// Set when the parser has declined its first look at the record, so the
/// peer resets only after the record has reached the parked read.
static PARKED_RESET_DECLINED: AtomicBool = AtomicBool::new(false);

struct ParkedReadNeedsMore;

impl AsyncEventHandler for ParkedReadNeedsMore {
    #[allow(clippy::manual_async_fn)]
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            let _ = conn.send(b"hi");
            // Parked before the record arrives. The parser declines its
            // first look at the record, as a framing parser does with a
            // partial frame, so the read parks again with the record unread,
            // which arms the receive that finds the reset. It takes the
            // record on its next look.
            let mut data = Vec::new();
            let mut declined = false;
            let parked = conn
                .with_data_result(|d| {
                    if !declined {
                        declined = true;
                        PARKED_RESET_DECLINED.store(true, Ordering::Release);
                        return ParseResult::Consumed(0);
                    }
                    data.extend_from_slice(d);
                    ParseResult::Consumed(d.len())
                })
                .await
                .map_err(|e| e.kind());
            let alive = conn.is_alive();
            let peer_closed = conn.peer_closed();
            let open = conn.peer_addr().is_some();
            // Without the receive error keeping the connection open, the
            // close would complete here and take the record with it.
            ringline::sleep(Duration::from_millis(200)).await;
            let (rest, end) = read_to_end(&mut conn).await;
            data.extend_from_slice(&rest);
            *PARKED_RESET_SEEN.lock().unwrap() = Some(ParkedReset {
                parked,
                alive,
                peer_closed,
                open,
                data,
                end,
            });
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        ParkedReadNeedsMore
    }
}

/// The task has a read parked when the peer sends a record, which the
/// parser declines on its first look, then resets. The read, parked again,
/// arms the receive that finds the reset, behind the record no task has
/// read: the read half ends with the reset, the connection stays open, and
/// the task reads the record and then `ConnectionReset`. The peer resets only
/// after the parser has declined the record; a reset that reached the socket
/// before that look would be read with no reader on kqueue and io_uring, and
/// the parked read would return it first. This holds on every backend,
/// including mio's poll selector, where
/// `a_reset_behind_an_unread_record_loses_no_plaintext` does not run because
/// there nothing reads to the reset without a reader.
#[test]
fn a_reset_behind_an_unread_record_with_a_read_parked_loses_no_plaintext() {
    let (shutdown, handles, certs, addr) = launch::<ParkedReadNeedsMore>();
    let (mut tls, mut tcp) = connect(&addr, &certs);
    tls.writer().write_all(b"ping").unwrap();
    while tls.wants_write() {
        tls.write_tls(&mut tcp).unwrap();
    }
    tcp.flush().unwrap();
    // Reset only once the parser has declined the record.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !PARKED_RESET_DECLINED.load(Ordering::Acquire) {
        assert!(
            std::time::Instant::now() < deadline,
            "the parser never saw the record"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    reset(tcp);
    let seen = wait_recorded(&PARKED_RESET_SEEN);
    stop(shutdown, handles);
    assert_eq!(
        seen.expect("the task was dropped before its read finished"),
        ParkedReset {
            parked: Ok(4),
            alive: false,
            peer_closed: true,
            open: true,
            data: b"ping".to_vec(),
            end: Err(ErrorKind::ConnectionReset),
        }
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
