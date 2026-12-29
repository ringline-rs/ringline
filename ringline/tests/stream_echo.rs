#![allow(clippy::manual_async_fn)]
//! Integration tests for `ConnStream`: `AsyncRead`, `AsyncWrite`, `AsyncBufRead`.

use std::future::Future;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use futures_util::io::{AsyncReadExt, AsyncWriteExt};
use ringline::{AsyncEventHandler, Config, ConfigBuilder, ConnStream, Connection, RinglineBuilder};

// ── Stream-based echo handler ────────────────────────────────────────

struct StreamEcho;

impl AsyncEventHandler for StreamEcho {
    fn on_accept(&self, conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            let mut stream = ConnStream::new(conn);
            loop {
                let data = match futures_util::AsyncBufReadExt::fill_buf(&mut stream).await {
                    Ok([]) => break, // EOF
                    Ok(buf) => buf.to_vec(),
                    Err(_) => break,
                };
                let n = data.len();
                if stream.write_all(&data).await.is_err() {
                    break;
                }
                futures_util::AsyncBufReadExt::consume_unpin(&mut stream, n);
            }
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        StreamEcho
    }
}

// ── AsyncRead-based echo handler ─────────────────────────────────────

struct ReadEcho;

impl AsyncEventHandler for ReadEcho {
    fn on_accept(&self, conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            let mut stream = ConnStream::new(conn);
            let mut buf = [0u8; 4096];
            loop {
                let n = match stream.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(_) => break,
                };
                if stream.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        ReadEcho
    }
}

// ── Handler that counts EOF via poll_close ───────────────────────────

struct CloseCounter {
    closed: Arc<AtomicUsize>,
}

impl AsyncEventHandler for CloseCounter {
    fn on_accept(&self, conn: Connection) -> impl Future<Output = ()> + 'static {
        let closed = self.closed.clone();
        async move {
            let mut stream = ConnStream::new(conn);
            // Echo once, then close.
            let mut buf = [0u8; 256];
            if let Ok(n) = stream.read(&mut buf).await
                && n > 0
            {
                let _ = stream.write_all(&buf[..n]).await;
            }
            // Explicitly close the stream.
            let _ = futures_util::AsyncWriteExt::close(&mut stream).await;
            closed.fetch_add(1, Ordering::Relaxed);
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        CloseCounter {
            closed: Arc::new(AtomicUsize::new(0)),
        }
    }
}

// ── Small-read handler (reads 1 byte at a time) ─────────────────────

struct TinyReadEcho;

impl AsyncEventHandler for TinyReadEcho {
    fn on_accept(&self, conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            let mut stream = ConnStream::new(conn);
            let mut byte = [0u8; 1];
            loop {
                match stream.read(&mut byte).await {
                    Ok(0) => break,
                    Ok(_) => {
                        if stream.write_all(&byte).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        TinyReadEcho
    }
}

// ── Helpers ──────────────────────────────────────────────────────────

fn test_config_builder() -> ConfigBuilder {
    ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .max_connections(64)
        .send_pool(64, 16384)
}

fn test_config() -> Config {
    test_config_builder().build().expect("valid config")
}

fn wait_for_server(addr: &str) {
    for _ in 0..200 {
        if TcpStream::connect(addr).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("server did not start on {addr}");
}

/// Retry `echo_round_trip` up to `max_attempts` times if the response is
/// shorter than `msg`. Used by close-after-echo tests to ride out a rare
/// race where the server's first read observes EOF before any data CQE
/// (so the handler closes without echoing) under heavy parallel-test load.
fn echo_round_trip_retry(addr: &str, msg: &[u8], max_attempts: u32) -> Vec<u8> {
    let mut last = Vec::new();
    for _ in 0..max_attempts {
        last = echo_round_trip(addr, msg);
        if last.len() == msg.len() {
            return last;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    last
}

fn echo_round_trip(addr: &str, msg: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(msg).unwrap();
    stream.flush().unwrap();

    let mut buf = vec![0u8; msg.len()];
    let mut total = 0;
    let mut last_progress = std::time::Instant::now();
    while total < msg.len() {
        match stream.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                last_progress = std::time::Instant::now();
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                // A timed-out read surfaces as WouldBlock, so retrying
                // unconditionally makes the socket timeout inert and turns a
                // stall into an unbounded hang. Bound it by time without
                // progress, as tls_echo.rs does.
                assert!(
                    last_progress.elapsed() < Duration::from_secs(30),
                    "no echo progress for 30s at {total}/{} bytes",
                    msg.len()
                );
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("read error: {e}"),
        }
    }
    buf.truncate(total);
    buf
}

// ── Tests ────────────────────────────────────────────────────────────

#[test]
fn stream_echo_bufread() {
    let (shutdown, handles) = RinglineBuilder::new(test_config())
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<StreamEcho>()
        .unwrap();
    let addr = shutdown.bound_addr().expect("bound address").to_string();

    wait_for_server(&addr);

    let msg = b"hello from ConnStream";
    let got = echo_round_trip(&addr, msg);
    assert_eq!(got, msg);

    // Multi-round trip.
    let mut stream = TcpStream::connect(&addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    for i in 0..10 {
        let payload = format!("message {i}");
        stream.write_all(payload.as_bytes()).unwrap();
        stream.flush().unwrap();
        let mut buf = vec![0u8; payload.len()];
        stream.read_exact(&mut buf).unwrap();
        assert_eq!(buf, payload.as_bytes());
    }

    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}

#[test]
fn stream_echo_async_read() {
    let (shutdown, handles) = RinglineBuilder::new(test_config())
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<ReadEcho>()
        .unwrap();
    let addr = shutdown.bound_addr().expect("bound address").to_string();

    wait_for_server(&addr);

    let msg = b"async read echo test";
    let got = echo_round_trip(&addr, msg);
    assert_eq!(got, msg);

    // Larger payload.
    let big = vec![0xABu8; 8192];
    let got = echo_round_trip(&addr, &big);
    assert_eq!(got, big);

    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}

/// EOF: client disconnects cleanly, server sees Ok(0) from read.
#[test]
fn stream_eof_on_client_close() {
    let (shutdown, handles) = RinglineBuilder::new(test_config())
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<ReadEcho>()
        .unwrap();
    let addr = shutdown.bound_addr().expect("bound address").to_string();

    wait_for_server(&addr);

    // Connect, send nothing, close immediately.
    let stream = TcpStream::connect(&addr).unwrap();
    drop(stream);

    // Connect, send data, read echo, then close.
    let mut stream = TcpStream::connect(&addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream.write_all(b"bye").unwrap();
    let mut buf = [0u8; 3];
    stream.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"bye");
    drop(stream);

    // Small delay so server processes the close.
    std::thread::sleep(Duration::from_millis(50));

    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}

/// poll_close (shutdown_write) doesn't panic and the handler completes cleanly.
#[test]
fn stream_poll_close() {
    let (shutdown, handles) = RinglineBuilder::new(test_config())
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<CloseCounter>()
        .unwrap();
    let addr = shutdown.bound_addr().expect("bound address").to_string();

    wait_for_server(&addr);

    // Send data, get echo. The handler calls close() then returns.
    let msg = b"ping";
    let got = echo_round_trip_retry(&addr, msg, 3);
    assert_eq!(got, msg);

    // Do it a few times to exercise close on multiple connections. Use the
    // retrying helper because the close-after-echo handler can race with
    // the kernel's recv multishot under heavy parallel-test load — a single
    // attempt can occasionally observe FIN before any echo bytes.
    for _ in 0..5 {
        let got = echo_round_trip_retry(&addr, b"test", 3);
        assert_eq!(got, b"test");
    }

    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}

/// Multiple concurrent connections on the same server.
#[test]
fn stream_concurrent_connections() {
    let (shutdown, handles) = RinglineBuilder::new(test_config())
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<StreamEcho>()
        .unwrap();
    let addr = shutdown.bound_addr().expect("bound address").to_string();

    wait_for_server(&addr);

    let threads: Vec<_> = (0..8)
        .map(|i| {
            let addr = addr.clone();
            std::thread::spawn(move || {
                let mut stream = TcpStream::connect(&addr).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                for j in 0..5 {
                    let msg = format!("conn{i}-msg{j}");
                    stream.write_all(msg.as_bytes()).unwrap();
                    stream.flush().unwrap();
                    let mut buf = vec![0u8; msg.len()];
                    stream.read_exact(&mut buf).unwrap();
                    assert_eq!(buf, msg.as_bytes());
                }
            })
        })
        .collect();

    for t in threads {
        t.join().unwrap();
    }

    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}

/// Small 1-byte reads exercise the accumulator drain path thoroughly.
#[test]
fn stream_tiny_reads() {
    let (shutdown, handles) = RinglineBuilder::new(test_config())
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<TinyReadEcho>()
        .unwrap();
    let addr = shutdown.bound_addr().expect("bound address").to_string();

    wait_for_server(&addr);

    let msg = b"abcdefghijklmnop";
    let got = echo_round_trip(&addr, msg);
    assert_eq!(got, msg);

    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}

/// Large payload that exceeds a single send pool slot (default 16384 bytes).
/// Exercises partial writes in poll_write.
#[test]
fn stream_large_payload() {
    let (shutdown, handles) = RinglineBuilder::new(test_config())
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<ReadEcho>()
        .unwrap();
    let addr = shutdown.bound_addr().expect("bound address").to_string();

    wait_for_server(&addr);

    // 64 KiB — larger than the default 16 KiB slot size, so write_all will
    // need multiple poll_write calls internally.
    let big = vec![0x42u8; 65536];
    let got = echo_round_trip(&addr, &big);
    assert_eq!(got, big);

    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}

// ── Error and flush behaviour (L1, D3) ───────────────────────────────
//
// These tests make no `wait_for_server` probe: `launch` returns with the
// listener bound and listening, so the test's own connection is the only one
// the handler sees, and its outcome is not mixed up with a probe's.

use std::sync::Mutex;
use std::sync::atomic::AtomicBool;

static READ_OUTCOME: Mutex<Option<String>> = Mutex::new(None);
static FILL_OUTCOME: Mutex<Option<String>> = Mutex::new(None);
static STALE_OUTCOME: Mutex<Option<String>> = Mutex::new(None);
static STALE_FILL_OUTCOME: Mutex<Option<String>> = Mutex::new(None);
static FLUSHED: AtomicBool = AtomicBool::new(false);
/// Bytes `WriteFlush` writes before it flushes; set by the test.
static FLUSH_PAYLOAD: AtomicUsize = AtomicUsize::new(0);

/// A payload the server's socket cannot take whole while the peer reads
/// nothing, so `flush` has sends left to wait for.
///
/// On Linux the payload exceeds the larger of `net.ipv4.tcp_wmem`'s maximum
/// and `net.core.wmem_max` by 1 MiB. tcp(7) gives `tcp_wmem`'s maximum as the
/// largest send buffer TCP uses when the application has not set `SO_SNDBUF`,
/// and the buffer counts more than the payload's bytes (below, 4,025,792 for
/// 3,264,512 queued), so it cannot hold the payload. A fixed 3.2 MB was not
/// enough on a Linux 7.2 host with both at 4194304: with the peer reading
/// nothing, the server socket's send buffer grew to 4194304 (`ss -tm`:
/// `tb4194304`, `w4025792`) and took all 3,276,800 bytes (3,264,512 in its
/// send queue, 12,288 in the client's receive queue), so `flush` rightly
/// resolved (RINGLINE-162). With this function's 5,242,880 bytes on that
/// host, the socket held 3,407,872 at the same point (3,395,584 queued,
/// 12,288 delivered) and ringline the rest, and `flush` waited. Elsewhere,
/// and where `/proc` cannot be read, it is 3.2 MB.
fn flush_payload_len() -> usize {
    const BASE: usize = 200 * 16384;
    #[cfg(target_os = "linux")]
    {
        let read = |path: &str| -> usize {
            std::fs::read_to_string(path)
                .ok()
                .and_then(|s| s.split_whitespace().last()?.parse().ok())
                .unwrap_or(0)
        };
        let ceiling = read("/proc/sys/net/ipv4/tcp_wmem").max(read("/proc/sys/net/core/wmem_max"));
        // A whole number of 16 KiB chunks above the ceiling.
        BASE.max((ceiling + (1 << 20)).div_ceil(16384) * 16384)
    }
    #[cfg(not(target_os = "linux"))]
    {
        BASE
    }
}

fn outcome(r: std::io::Result<usize>) -> String {
    match r {
        Ok(n) => format!("Ok({n})"),
        Err(e) => format!("Err({:?})", e.kind()),
    }
}

struct ReadOnce;

impl AsyncEventHandler for ReadOnce {
    fn on_accept(&self, conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            let mut stream = ConnStream::new(conn);
            let mut buf = [0u8; 16];
            let out = outcome(stream.read(&mut buf).await);
            *READ_OUTCOME.lock().unwrap() = Some(out);
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        ReadOnce
    }
}

struct FillOnce;

impl AsyncEventHandler for FillOnce {
    fn on_accept(&self, conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            let mut stream = ConnStream::new(conn);
            let out = outcome(
                futures_util::AsyncBufReadExt::fill_buf(&mut stream)
                    .await
                    .map(|b| b.len()),
            );
            *FILL_OUTCOME.lock().unwrap() = Some(out);
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        FillOnce
    }
}

/// Waits, for at most 5 s, until the stream's connection slot has been
/// released (`is_recv_direct` turns false), so a read after it takes
/// `ConnStream`'s stale-generation path.
async fn wait_for_slot_release(stream: &ConnStream) {
    for _ in 0..500 {
        if !stream.is_recv_direct() {
            return;
        }
        ringline::sleep(Duration::from_millis(10)).await;
    }
    panic!("connection slot not released within 5 s");
}

/// Moves the stream into a standalone task that reads only after the peer's
/// reset has closed the connection and released its slot, so the read takes
/// `ConnStream`'s stale-generation path.
struct ReadAfterClose;

impl AsyncEventHandler for ReadAfterClose {
    fn on_accept(&self, conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            let mut stream = ConnStream::new(conn);
            let handle = ringline::spawn_with_handle(async move {
                wait_for_slot_release(&stream).await;
                let mut buf = [0u8; 16];
                let out = outcome(stream.read(&mut buf).await);
                *STALE_OUTCOME.lock().unwrap() = Some(out);
            })
            .expect("spawn");
            let _ = handle.await;
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        ReadAfterClose
    }
}

/// `ReadAfterClose` with `fill_buf` in place of `read`.
struct FillAfterClose;

impl AsyncEventHandler for FillAfterClose {
    fn on_accept(&self, conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            let mut stream = ConnStream::new(conn);
            let handle = ringline::spawn_with_handle(async move {
                wait_for_slot_release(&stream).await;
                let out = outcome(
                    futures_util::AsyncBufReadExt::fill_buf(&mut stream)
                        .await
                        .map(|b| b.len()),
                );
                *STALE_FILL_OUTCOME.lock().unwrap() = Some(out);
            })
            .expect("spawn");
            let _ = handle.await;
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        FillAfterClose
    }
}

struct WriteFlush;

impl AsyncEventHandler for WriteFlush {
    fn on_accept(&self, conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            let mut stream = ConnStream::new(conn);
            // Larger than the server's send buffer can grow to, and the
            // client does not read at first, so the kernel cannot take it
            // all (`flush_payload_len`).
            let big = vec![0x5Au8; FLUSH_PAYLOAD.load(Ordering::SeqCst)];
            if stream.write_all(&big).await.is_err() || stream.flush().await.is_err() {
                return;
            }
            FLUSHED.store(true, Ordering::SeqCst);
            // Keep the connection until the peer closes.
            let mut b = [0u8; 1];
            let _ = stream.read(&mut b).await;
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        WriteFlush
    }
}

/// `setsockopt` of an `int` or `linger` option, asserting success.
fn set_opt<T>(fd: std::os::fd::RawFd, name: libc::c_int, value: &T, what: &str) {
    // SAFETY: `fd` is a valid socket and `value` points to `size_of::<T>()`
    // readable bytes.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            name,
            (value as *const T).cast(),
            std::mem::size_of::<T>() as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0, "{what}: {}", std::io::Error::last_os_error());
}

/// Connect to `addr`, setting `SO_RCVBUF` to `rcvbuf` before the connect when
/// given (the receive window is fixed at the handshake).
fn connect_with(addr: &str, rcvbuf: Option<libc::c_int>) -> TcpStream {
    use std::os::fd::FromRawFd;
    let sa: std::net::SocketAddrV4 = addr.parse().expect("IPv4 address");
    // SAFETY: plain socket creation; the fd is owned by the TcpStream below.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
    assert!(fd >= 0, "socket: {}", std::io::Error::last_os_error());
    // SAFETY: `fd` is a socket this function just created and nothing else owns.
    let stream = unsafe { TcpStream::from_raw_fd(fd) };
    if let Some(size) = rcvbuf {
        set_opt(fd, libc::SO_RCVBUF, &size, "SO_RCVBUF");
    }
    // SAFETY: an all-zero sockaddr_in is valid; the fields are set below.
    let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    {
        sin.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
    }
    sin.sin_family = libc::AF_INET as libc::sa_family_t;
    sin.sin_port = sa.port().to_be();
    sin.sin_addr.s_addr = u32::from_ne_bytes(sa.ip().octets());
    // SAFETY: `sin` is a valid sockaddr_in of the length passed.
    let rc = unsafe {
        libc::connect(
            fd,
            (&sin as *const libc::sockaddr_in).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0, "connect: {}", std::io::Error::last_os_error());
    stream
}

/// Connect and close with `SO_LINGER {on, 0}`, so the server's connection
/// receives a reset.
fn reset_client(addr: &str) {
    let client = connect_with(addr, None);
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    set_opt(
        std::os::fd::AsRawFd::as_raw_fd(&client),
        libc::SO_LINGER,
        &linger,
        "SO_LINGER",
    );
    drop(client);
}

fn wait_outcome(slot: &Mutex<Option<String>>) -> String {
    for _ in 0..500 {
        if let Some(s) = slot.lock().unwrap().clone() {
            return s;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("handler did not record an outcome");
}

fn reset_outcome<H: AsyncEventHandler>(slot: &Mutex<Option<String>>) -> String {
    *slot.lock().unwrap() = None;
    let (shutdown, handles) = RinglineBuilder::new(test_config())
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<H>()
        .unwrap();
    let addr = shutdown.bound_addr().expect("bound address").to_string();
    reset_client(&addr);
    let out = wait_outcome(slot);
    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
    out
}

#[test]
fn stream_poll_read_returns_reset_error() {
    assert_eq!(
        reset_outcome::<ReadOnce>(&READ_OUTCOME),
        "Err(ConnectionReset)"
    );
}

#[test]
fn stream_poll_fill_buf_returns_reset_error() {
    assert_eq!(
        reset_outcome::<FillOnce>(&FILL_OUTCOME),
        "Err(ConnectionReset)"
    );
}

#[test]
fn stream_read_after_close_returns_reset_error() {
    assert_eq!(
        reset_outcome::<ReadAfterClose>(&STALE_OUTCOME),
        "Err(ConnectionReset)"
    );
}

#[test]
fn stream_fill_buf_after_close_returns_reset_error() {
    assert_eq!(
        reset_outcome::<FillAfterClose>(&STALE_FILL_OUTCOME),
        "Err(ConnectionReset)"
    );
}

#[test]
fn stream_flush_waits_for_queued_sends() {
    FLUSHED.store(false, Ordering::SeqCst);
    let payload = flush_payload_len();
    FLUSH_PAYLOAD.store(payload, Ordering::SeqCst);
    let (shutdown, handles) = RinglineBuilder::new(
        test_config_builder()
            // `poll_write` fails, rather than waits, when the pool is full,
            // so the pool holds the whole payload, with room to spare.
            .send_pool(
                u16::try_from(payload / 16384 + 64).expect("payload fits a u16 pool"),
                16384,
            )
            .build()
            .expect("valid config"),
    )
    .bind("127.0.0.1:0".parse().unwrap())
    .launch::<WriteFlush>()
    .unwrap();
    let addr = shutdown.bound_addr().expect("bound address").to_string();

    let mut client = connect_with(&addr, Some(8192));
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    // Not reading: the queued sends cannot all complete.
    std::thread::sleep(Duration::from_millis(500));
    assert!(
        !FLUSHED.load(Ordering::SeqCst),
        "flush resolved while the peer had not read the queued bytes"
    );
    let mut total = 0usize;
    let mut buf = vec![0u8; 65536];
    while total < payload {
        let n = client.read(&mut buf).unwrap();
        assert!(n > 0, "early EOF at {total}");
        total += n;
    }
    for _ in 0..200 {
        if FLUSHED.load(Ordering::SeqCst) {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(FLUSHED.load(Ordering::SeqCst), "flush never resolved");
    drop(client);
    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}
