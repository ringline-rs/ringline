//! A send that cannot finish waits in the runtime, behind a `POLLOUT` poll, and
//! holds no io-wq worker thread. A send on a full socket whose peer has
//! half-closed used to hold one `iou-wrk` thread per connection, with no limit
//! from `iowq_max_workers` (#605).
//!
//! Most tests send more than loopback's socket buffers hold for a peer that does
//! not read, check that the send has stalled, and count the process's `iou-wrk`
//! threads. The control pushes a `MSG_WAITALL` send through its own ring, which
//! io_uring hands to an io-wq worker once the peer half-closes, and expects a
//! thread.
//!
//! The tests share counters, so they take a lock.
//!
//! On mio, which has no io-wq, the tests that stall a send check that every
//! byte arrives once the peer reads. Tests of io_uring mechanisms (the
//! zero-copy send, the multishot poll, the `MSG_WAITALL` control) run on
//! io_uring only. The Unix shutdown tests run on both backends; their
//! expectation differs on macOS, whose kernel does not fail a write after a
//! Unix peer's `SHUT_RD` or full shutdown.

#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use ringline::{
    AsyncEventHandler, Config, ConfigBuilder, Connection, GuardBox, ParseResult, RegionId,
    RinglineBuilder, SendGuard, SendPart, TlsConfig,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

/// Serialises the tests, which share the counters below and count the process's
/// threads.
static LOCK: Mutex<()> = Mutex::new(());
/// Handlers whose send finished.
static DONE: AtomicUsize = AtomicUsize::new(0);
/// Bytes each handler sends.
static LEN: AtomicUsize = AtomicUsize::new(0);
/// The errno of the last failed send.
static SEND_ERRNO: AtomicI32 = AtomicI32::new(0);

const CHUNK: usize = 16 * 1024;
/// Holds one TLS record.
const SLOT: u32 = 32 * 1024;
const CONNS: usize = 16;
/// Peers of the tests that stall a payload larger than a socket can buffer.
/// Four keep a TLS test's records within `config(4096)`'s pool.
const LARGE_CONNS: usize = 4;
/// A payload larger than a loopback connection buffers, with a peer that does
/// not read, at macOS's default autotune maxima (`net.inet.tcp.autosndbufmax`
/// and `autorcvbufmax`, 4 MiB each) and Linux's default `tcp_wmem` and
/// `tcp_rmem` maxima (4 MiB and 6 MiB). At 4 MiB a send could be written in
/// full before the peer read, and finish inside the test's check that none
/// has.
const LARGE: usize = 12 << 20;

const SINGLE_SLOT: u8 = 0;
const SPANS_SLOTS: u8 = 1;
const GUARD: u8 = 2;

/// Byte `i` of every payload: a rolling pattern, so reordered or repeated
/// chunks fail the comparison.
fn pattern(i: usize) -> u8 {
    (i.wrapping_mul(7).wrapping_add(13) % 251) as u8
}

fn payload(start: usize, len: usize) -> Vec<u8> {
    (start..start + len).map(pattern).collect()
}

/// The `iou-wrk` threads of this process. The mio backend has no io-wq, so
/// none.
#[cfg(not(any(has_io_uring, uring_engine_only)))]
fn iou_threads() -> usize {
    0
}

/// The `iou-wrk` threads of this process.
#[cfg(any(has_io_uring, uring_engine_only))]
fn iou_threads() -> usize {
    std::fs::read_dir("/proc/self/task")
        .unwrap()
        .filter(|t| {
            let comm = t.as_ref().unwrap().path().join("comm");
            std::fs::read_to_string(comm).is_ok_and(|c| c.starts_with("iou-wrk"))
        })
        .count()
}

fn config(send_slots: u16) -> Config {
    config_with_tick(send_slots, 1000)
}

fn config_with_tick(send_slots: u16, tick_us: u64) -> Config {
    ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(256)
        .max_connections(64)
        .send_pool(send_slots, SLOT)
        .tick_timeout_us(tick_us)
        .build()
        .expect("valid config")
}

fn connect(addr: std::net::SocketAddr) -> TcpStream {
    let stream = (0..200)
        .find_map(|_| match TcpStream::connect(addr) {
            Ok(s) => Some(s),
            Err(_) => {
                std::thread::sleep(Duration::from_millis(10));
                None
            }
        })
        .expect("server did not accept the connection");
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    stream
}

/// A small receive buffer, so a peer that reads paces the sender.
fn small_rcvbuf(stream: &TcpStream) {
    let len: libc::c_int = 64 * 1024;
    // SAFETY: `len` outlives the call, and the fd is open.
    let rc = unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&raw const len).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0);
}

fn read_payload(stream: &mut impl Read, len: usize, what: &str) {
    let mut got = vec![0u8; len];
    stream
        .read_exact(&mut got)
        .unwrap_or_else(|e| panic!("{what}: payload not delivered in full: {e}"));
    if let Some(i) = (0..len).find(|&i| got[i] != pattern(i)) {
        panic!("{what}: payload differs at byte {i}");
    }
}

fn stop(runtime: &ringline::Runtime, handles: Vec<JoinHandle<Result<(), ringline::Error>>>) {
    runtime.shutdown();
    for h in handles {
        h.join().expect("worker panicked").expect("worker error");
    }
}

fn wait_for_done(want: usize) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while DONE.load(Ordering::SeqCst) < want {
        assert!(Instant::now() < deadline, "the sends did not finish");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn reset(len: usize) {
    DONE.store(0, Ordering::SeqCst);
    SEND_ERRNO.store(0, Ordering::SeqCst);
    LEN.store(len, Ordering::SeqCst);
}

struct VecGuard(Vec<u8>);

impl SendGuard for VecGuard {
    fn as_bytes(&self) -> &[u8] {
        &self.0
    }
    fn region(&self) -> RegionId {
        RegionId::UNREGISTERED
    }
}

/// Sends `LEN` bytes, the way `MODE` names. `SINGLE_SLOT` is one `send` per pool
/// slot, `SPANS_SLOTS` one coalesced `sendmsg` run, and `GUARD` a `SendMsgZc`. A
/// `SendMsgZc` can return `-ENOMEM` under `RLIMIT_MEMLOCK` and continue as plain
/// sends (#642).
async fn send_all<const MODE: u8>(conn: &mut Connection) {
    let len = LEN.load(Ordering::SeqCst);
    let sent = match MODE {
        SINGLE_SLOT => {
            let mut sent = Ok(0);
            for start in (0..len).step_by(CHUNK) {
                sent = match conn.send(&payload(start, CHUNK.min(len - start))) {
                    Ok(fut) => fut.await,
                    Err(e) => Err(e),
                };
                if sent.is_err() {
                    break;
                }
            }
            sent
        }
        SPANS_SLOTS => match conn.send(&payload(0, len)) {
            Ok(fut) => fut.await,
            Err(e) => Err(e),
        },
        _ => {
            let guard = GuardBox::new(VecGuard(payload(0, len)));
            match conn.send_parts().submit_batch(vec![SendPart::Guard(guard)]) {
                Ok((_, fut)) => fut.await,
                Err(e) => Err(e),
            }
        }
    };
    match sent {
        Ok(_) => {
            DONE.fetch_add(1, Ordering::SeqCst);
        }
        Err(e) => SEND_ERRNO.store(e.raw_os_error().unwrap_or(-1), Ordering::SeqCst),
    }
}

/// Reads until the peer's FIN, then sends.
struct SendAfterFin<const MODE: u8>;

impl<const MODE: u8> AsyncEventHandler for SendAfterFin<MODE> {
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            while conn
                .with_data(|data| ParseResult::Consumed(data.len()))
                .await
                > 0
            {}
            send_all::<MODE>(&mut conn).await;
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        SendAfterFin
    }
}

/// Sends once a byte arrives, and leaves the connection open until the peer
/// closes it.
struct SendOnByte<const MODE: u8>;

impl<const MODE: u8> AsyncEventHandler for SendOnByte<MODE> {
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            conn.with_data(|data| ParseResult::Consumed(data.len()))
                .await;
            send_all::<MODE>(&mut conn).await;
            while conn
                .with_data(|data| ParseResult::Consumed(data.len()))
                .await
                > 0
            {}
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        SendOnByte
    }
}

/// `conns` half-closed peers stall `len` bytes each, with no thread, and every
/// byte arrives once they read.
fn stalled_peers_hold_no_thread<H: AsyncEventHandler>(config: Config, conns: usize, len: usize) {
    let _lock = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset(len);
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<H>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");
    let mut peers: Vec<TcpStream> = (0..conns).map(|_| connect(addr)).collect();
    for peer in &mut peers {
        peer.write_all(b"go").unwrap();
        peer.shutdown(Shutdown::Write).unwrap();
    }
    std::thread::sleep(Duration::from_millis(500));

    assert_eq!(DONE.load(Ordering::SeqCst), 0, "no send may have finished");
    assert_eq!(SEND_ERRNO.load(Ordering::SeqCst), 0);
    assert_eq!(iou_threads(), 0, "a stalled send holds a worker thread");

    for peer in &mut peers {
        read_payload(peer, len, "half-closed peer");
    }
    wait_for_done(conns);
    drop(peers);
    stop(&runtime, handles);
}

/// A send of one pool slot on a socket that is already full, whose peer then
/// half-closes: the FIN moves it from the one-shot poll to the multishot poll.
/// The FIN closes nothing, so the handler's later sends wait on the same
/// poll, and the peer reads the whole payload before the FIN the handler's
/// return sends.
#[test]
fn a_fin_during_a_single_slot_send_holds_no_thread() {
    let _lock = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset(16 << 20);
    let (runtime, handles) = RinglineBuilder::new(config(64))
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<SendOnByte<SINGLE_SLOT>>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");
    let mut peers: Vec<TcpStream> = (0..CONNS).map(|_| connect(addr)).collect();
    for peer in &mut peers {
        peer.write_all(b"go").unwrap();
    }
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(DONE.load(Ordering::SeqCst), 0, "no send may have finished");
    assert_eq!(iou_threads(), 0, "a stalled send holds a worker thread");

    for peer in &mut peers {
        peer.shutdown(Shutdown::Write).unwrap();
    }
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(iou_threads(), 0, "a stalled send holds a worker thread");

    for peer in &mut peers {
        let mut got = Vec::new();
        peer.read_to_end(&mut got).expect("the peer sees EOF");
        assert_eq!(
            got.len(),
            16 << 20,
            "the whole payload arrives after the FIN"
        );
        if let Some(i) = (0..got.len()).find(|&i| got[i] != pattern(i)) {
            panic!("payload differs at byte {i}");
        }
    }
    drop(peers);
    stop(&runtime, handles);
}

#[test]
fn coalesced_sends_to_half_closed_peers_hold_no_thread() {
    stalled_peers_hold_no_thread::<SendAfterFin<SPANS_SLOTS>>(config(4096), LARGE_CONNS, LARGE);
}

#[test]
fn guard_sends_to_half_closed_peers_hold_no_thread() {
    stalled_peers_hold_no_thread::<SendAfterFin<GUARD>>(config(64), LARGE_CONNS, LARGE);
}

#[test]
fn tls_sends_to_half_closed_peers_hold_no_thread() {
    let _lock = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let len = LARGE;
    reset(len);
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let key = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    let certs = vec![CertificateDer::from(cert.cert)];
    let key: PrivateKeyDer<'static> = key.into();
    let server = TlsConfig::builder()
        .cert(certs.clone(), key)
        .build()
        .unwrap();
    let (runtime, handles) = RinglineBuilder::new(config(4096))
        .bind_tls("127.0.0.1:0".parse().unwrap(), server)
        .launch::<SendAfterFin<SPANS_SLOTS>>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");

    let mut roots = rustls::RootCertStore::empty();
    roots.add(certs[0].clone()).unwrap();
    let client = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let mut peers: Vec<_> = (0..LARGE_CONNS)
        .map(|_| {
            let name: ServerName<'_> = "localhost".try_into().unwrap();
            let mut tls = rustls::ClientConnection::new(client.clone(), name).unwrap();
            let mut tcp = connect(addr);
            while tls.is_handshaking() {
                tls.complete_io(&mut tcp).expect("handshake");
            }
            tls.writer().write_all(b"go").unwrap();
            tls.complete_io(&mut tcp).expect("write");
            tcp.shutdown(Shutdown::Write).unwrap();
            (tls, tcp)
        })
        .collect();
    std::thread::sleep(Duration::from_millis(500));

    assert_eq!(DONE.load(Ordering::SeqCst), 0, "no send may have finished");
    assert_eq!(iou_threads(), 0, "a stalled send holds a worker thread");

    for (tls, tcp) in &mut peers {
        read_payload(&mut rustls::Stream::new(tls, tcp), len, "TLS peer");
    }
    wait_for_done(LARGE_CONNS);
    drop(peers);
    stop(&runtime, handles);
}

/// A zero-copy send to a half-closed peer, small enough to fit under
/// `RLIMIT_MEMLOCK`, stalls with no thread and arrives intact. Under a limit of at
/// least 64 MiB, which CI's unlimited limit meets, it also checks that the send
/// stayed zero-copy.
#[test]
#[cfg(any(has_io_uring, uring_engine_only))]
fn a_zero_copy_send_to_a_half_closed_peer_holds_no_thread() {
    use ringline::metrics::{POOL, pool};
    let _lock = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let len = 4 << 20;
    reset(len);
    let enomem = || POOL.value(pool::SEND_ZC_ENOMEM).unwrap_or(0);
    let before = enomem();
    let (runtime, handles) = RinglineBuilder::new(config(64))
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<SendAfterFin<GUARD>>()
        .expect("launch");
    let mut peer = connect(runtime.bound_addr().expect("bound address"));
    peer.write_all(b"go").unwrap();
    peer.shutdown(Shutdown::Write).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(DONE.load(Ordering::SeqCst), 0, "the send must have stalled");
    assert_eq!(iou_threads(), 0, "a stalled send holds a worker thread");
    read_payload(&mut peer, len, "zero-copy send");
    wait_for_done(1);

    let mut memlock = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `memlock` outlives the call.
    assert_eq!(
        unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut memlock) },
        0
    );
    if memlock.rlim_cur >= 64 << 20 {
        assert_eq!(enomem() - before, 0, "the send was not zero-copy");
    }
    drop(peer);
    stop(&runtime, handles);
}

/// A peer that reads paces a large send, half-closed (`fin`) or not. It stops
/// and starts the poll hundreds of times. On io_uring the time limit fails a
/// transfer that is held to the 1 s backstop. On mio the limit is not
/// checked: on a loaded macOS host the 64 MiB transfer has
/// taken 12.9 s.
fn paced_send_arrives_intact<H: AsyncEventHandler>(fin: bool) {
    let _lock = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let len = 64 << 20;
    reset(len);
    let (runtime, handles) = RinglineBuilder::new(config(64))
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<H>()
        .expect("launch");
    let mut peer = connect(runtime.bound_addr().expect("bound address"));
    small_rcvbuf(&peer);
    peer.write_all(b"go").unwrap();
    if fin {
        peer.shutdown(Shutdown::Write).unwrap();
    }

    let start = Instant::now();
    let mut head = vec![0u8; len / 2];
    peer.read_exact(&mut head).expect("first half delivered");
    // Before the send finishes: below Linux 6.13 a close's lead runs on an io-wq
    // worker.
    assert_eq!(
        DONE.load(Ordering::SeqCst),
        0,
        "the send must still be going"
    );
    assert_eq!(iou_threads(), 0, "the send took a worker thread");
    let mut tail = vec![0u8; len - len / 2];
    peer.read_exact(&mut tail).expect("second half delivered");
    let took = start.elapsed();
    wait_for_done(1);
    head.extend_from_slice(&tail);
    if let Some(i) = (0..len).find(|&i| head[i] != pattern(i)) {
        panic!("paced peer: payload differs at byte {i}");
    }
    #[cfg(any(has_io_uring, uring_engine_only))]
    assert!(
        took < Duration::from_secs(10),
        "held to the backstop: {took:?}"
    );
    #[cfg(not(any(has_io_uring, uring_engine_only)))]
    let _ = took;
    drop(peer);
    stop(&runtime, handles);
}

#[test]
fn a_half_closed_reader_is_not_held_to_the_backstop() {
    paced_send_arrives_intact::<SendAfterFin<GUARD>>(true);
}

#[test]
fn a_paced_send_arrives_intact_without_a_fin() {
    paced_send_arrives_intact::<SendOnByte<GUARD>>(false);
}

/// The socket closes once the send that waited on a multishot poll finishes:
/// the poll does not hold it open.
#[test]
#[cfg(any(has_io_uring, uring_engine_only))]
fn a_connection_with_a_multishot_poll_closes() {
    let _lock = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let len = 8 << 20;
    reset(len);
    let (runtime, handles) = RinglineBuilder::new(config(64))
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<SendAfterFin<GUARD>>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");
    let mut peer = connect(addr);
    peer.write_all(b"go").unwrap();
    peer.shutdown(Shutdown::Write).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(DONE.load(Ordering::SeqCst), 0, "the send must have stalled");

    read_payload(&mut peer, len, "half-closed peer");
    let mut rest = Vec::new();
    peer.read_to_end(&mut rest).expect("the peer sees EOF");
    assert!(rest.is_empty());
    drop(peer);

    // The port in hex, as a local address in `/proc/net/tcp`, on a socket that
    // is not the listener (state 0A).
    let local = format!(":{:04X} ", addr.port());
    let open = || {
        std::fs::read_to_string("/proc/self/net/tcp")
            .unwrap()
            .lines()
            .filter(|l| {
                let mut fields = l.split_whitespace();
                let local_addr = fields.nth(1).unwrap_or("");
                let state = fields.nth(1).unwrap_or("");
                format!("{local_addr} ").contains(&local) && state != "0A"
            })
            .count()
    };
    let deadline = Instant::now() + Duration::from_secs(5);
    while open() > 0 {
        assert!(Instant::now() < deadline, "the socket stayed open");
        std::thread::sleep(Duration::from_millis(10));
    }
    stop(&runtime, handles);
}

/// A poll does not report a Unix peer's `SHUT_RD`, where a send fails `EPIPE`.
/// On Linux the backstop finds it. On macOS a write after it returns `EAGAIN`
/// until the peer closes, so there the send waits for the close.
#[test]
fn a_unix_peers_shut_rd_fails_the_send() {
    unix_peer_shutdown_fails_the_send(1000, Shutdown::Read);
}

/// The same with no tick. On Linux nothing but the backstop's own deadline
/// ends the worker's wait, so the send fails only if that deadline bounds it.
#[test]
fn a_unix_peers_shut_rd_fails_the_send_without_a_tick() {
    unix_peer_shutdown_fails_the_send(0, Shutdown::Read);
}

/// A Unix peer's `shutdown(Both)` while a send waits for room fails the send
/// with `EPIPE`, on macOS once the peer closes.
#[test]
fn a_unix_peers_full_shutdown_fails_the_send() {
    unix_peer_shutdown_fails_the_send(1000, Shutdown::Both);
}

/// The same with no tick.
#[test]
fn a_unix_peers_full_shutdown_fails_the_send_without_a_tick() {
    unix_peer_shutdown_fails_the_send(0, Shutdown::Both);
}

/// A TCP peer that does not read shuts down both directions while a send waits
/// for room. On macOS the peer's kernel resets the connection when data arrives
/// after its `SHUT_RD`, and that reaches the backend as an event. The send
/// fails with `ECONNRESET` if the backend's hangup check read the socket's
/// error before the write, and otherwise with the write's own error, `EPIPE` or
/// `ECONNRESET`. Linux sends nothing for `SHUT_RD`, so the peer's
/// window stays closed and the send waits, on both backends, until the peer
/// closes, which resets the connection because it holds unread data. Either
/// way the send must fail, never finish, within 3 s of the close, and the
/// test polls with deadlines, so it cannot hang the run.
#[test]
fn a_tcp_peers_full_shutdown_fails_the_send_by_its_close() {
    let _lock = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset(LARGE);
    let (runtime, handles) = RinglineBuilder::new(config(64))
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<SendOnByte<SINGLE_SLOT>>()
        .expect("launch");
    let mut peer = connect(runtime.bound_addr().expect("bound address"));
    peer.write_all(b"go").unwrap();
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(DONE.load(Ordering::SeqCst), 0, "the send must have stalled");
    assert_eq!(SEND_ERRNO.load(Ordering::SeqCst), 0);

    peer.shutdown(Shutdown::Both).unwrap();
    let start = Instant::now();
    while SEND_ERRNO.load(Ordering::SeqCst) == 0
        && DONE.load(Ordering::SeqCst) == 0
        && start.elapsed() < Duration::from_millis(1500)
    {
        std::thread::sleep(Duration::from_millis(10));
    }
    let after_shutdown = SEND_ERRNO.load(Ordering::SeqCst);
    eprintln!(
        "errno {after_shutdown} {:?} after shutdown(Both)",
        start.elapsed()
    );
    if cfg!(target_vendor = "apple") {
        assert!(
            after_shutdown == libc::EPIPE || after_shutdown == libc::ECONNRESET,
            "macOS fails the write before the peer closes, got errno {after_shutdown}"
        );
    }
    drop(peer);
    let deadline = Instant::now() + Duration::from_secs(3);
    while SEND_ERRNO.load(Ordering::SeqCst) == 0 && DONE.load(Ordering::SeqCst) == 0 {
        assert!(
            Instant::now() < deadline,
            "the send neither failed nor finished within 3 s of the peer's close"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(DONE.load(Ordering::SeqCst), 0, "the send must not finish");
    let errno = SEND_ERRNO.load(Ordering::SeqCst);
    assert!(
        errno == libc::EPIPE || errno == libc::ECONNRESET,
        "the send failed with errno {errno}"
    );
    stop(&runtime, handles);
}

/// Fails the test unless the stalled send fails with `EPIPE` within 3 s. The
/// test polls with that deadline, so a send that never ends fails the test
/// instead of hanging the run.
fn expect_epipe(what: &str) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while SEND_ERRNO.load(Ordering::SeqCst) == 0 && DONE.load(Ordering::SeqCst) == 0 {
        assert!(
            Instant::now() < deadline,
            "the send neither failed nor finished within 3 s of {what}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(DONE.load(Ordering::SeqCst), 0, "the send must not finish");
    assert_eq!(SEND_ERRNO.load(Ordering::SeqCst), libc::EPIPE);
}

/// A handler's send to a Unix peer that does not read stalls, and the peer then
/// shuts down `how`.
///
/// On Linux the send must fail with `EPIPE` within 3 s, on both backends: a
/// peer's `SHUT_RD` changes no readiness, so the send backstop finds it.
///
/// On macOS, a write after a Unix peer's `SHUT_RD` or full shutdown returns
/// `EAGAIN`, and the kernel reports only end of stream (for `Both`), so the
/// send must still wait 1.5 s after the shutdown, past one backstop retry. It
/// must then fail with `EPIPE` within 3 s of the peer's close, which reports
/// end of stream for writing.
fn unix_peer_shutdown_fails_the_send(tick_us: u64, how: Shutdown) {
    use std::os::unix::net::UnixStream;

    let _lock = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    reset(8 << 20);
    let dir = std::env::temp_dir().join(format!(
        "ringline-605-{}-{tick_us}-{how:?}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("sock");
    let (runtime, handles) = RinglineBuilder::new(config_with_tick(64, tick_us))
        .bind_unix(&path)
        .launch::<SendOnByte<SINGLE_SLOT>>()
        .expect("launch");
    let mut peer = UnixStream::connect(&path).expect("connect");
    peer.write_all(b"go").unwrap();
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(DONE.load(Ordering::SeqCst), 0, "the send must have stalled");
    assert_eq!(SEND_ERRNO.load(Ordering::SeqCst), 0);

    peer.shutdown(how).unwrap();
    if cfg!(target_vendor = "apple") {
        std::thread::sleep(Duration::from_millis(1500));
        assert_eq!(DONE.load(Ordering::SeqCst), 0, "the send must still wait");
        assert_eq!(
            SEND_ERRNO.load(Ordering::SeqCst),
            0,
            "the send must still wait"
        );
        drop(peer);
        expect_epipe("the peer's close");
    } else {
        expect_epipe(&format!("the peer's shutdown({how:?})"));
        drop(peer);
    }
    stop(&runtime, handles);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The control: a `MSG_WAITALL` send, pushed through a ring of the test's own
/// with no runtime, on a full socket whose peer has half-closed holds an
/// `iou-wrk` thread. It shows `iou_threads` counts them.
#[test]
#[cfg(any(has_io_uring, uring_engine_only))]
fn a_waitall_send_on_a_half_closed_peer_holds_a_thread() {
    use io_uring::{IoUring, opcode, types};
    let _lock = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (ours, _) = listener.accept().unwrap();
    let data = vec![7u8; 64 << 20];
    let mut ring = IoUring::new(8).expect("ring");
    let send = opcode::Send::new(
        types::Fd(ours.as_raw_fd()),
        data.as_ptr(),
        data.len() as u32,
    )
    .flags(libc::MSG_WAITALL)
    .build()
    .user_data(1);
    // SAFETY: `data` and `ours` outlive the request: the test waits for its
    // CQE before dropping either.
    unsafe { ring.submission().push(&send) }.expect("push");
    ring.submit().expect("submit");
    std::thread::sleep(Duration::from_millis(500));
    let before = iou_threads();
    peer.shutdown(Shutdown::Write).unwrap();
    std::thread::sleep(Duration::from_millis(500));
    let after = iou_threads();
    // Closing the peer with unread bytes resets the connection, so the send
    // fails. Wait for its completion before `data` and the ring go.
    drop(peer);
    ring.submit_and_wait(1).expect("wait");
    drop(ours);
    assert_eq!(before, 0, "the send held a thread before the half-close");
    assert!(after >= 1, "the send should hold a worker thread");
}
