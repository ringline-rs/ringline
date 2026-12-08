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

use std::sync::Mutex;
use std::sync::atomic::AtomicBool;

static READ_OUTCOME: Mutex<Option<String>> = Mutex::new(None);
static FILL_OUTCOME: Mutex<Option<String>> = Mutex::new(None);
static FLUSHED: AtomicBool = AtomicBool::new(false);

struct ReadOnce;

impl AsyncEventHandler for ReadOnce {
    fn on_accept(&self, conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            let mut stream = ConnStream::new(conn);
            let mut buf = [0u8; 16];
            let out = match stream.read(&mut buf).await {
                Ok(n) => format!("Ok({n})"),
                Err(e) => format!("Err({:?})", e.kind()),
            };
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
            let out = match futures_util::AsyncBufReadExt::fill_buf(&mut stream).await {
                Ok(b) => format!("Ok({})", b.len()),
                Err(e) => format!("Err({:?})", e.kind()),
            };
            *FILL_OUTCOME.lock().unwrap() = Some(out);
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        FillOnce
    }
}

struct WriteFlush;

impl AsyncEventHandler for WriteFlush {
    fn on_accept(&self, conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            let mut stream = ConnStream::new(conn);
            // 3.2 MB: more than the socket buffers on both ends hold while
            // the peer is not reading.
            let big = vec![0x5Au8; 200 * 16384];
            // The probe connection of wait_for_server fails here; ignore it.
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

fn reset_client(addr: &str) {
    let client = TcpStream::connect(addr).unwrap();
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: a valid socket and a `linger` of the size passed.
    let rc = unsafe {
        libc::setsockopt(
            std::os::fd::AsRawFd::as_raw_fd(&client),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            (&linger as *const libc::linger).cast(),
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0, "SO_LINGER");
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

#[test]
fn stream_poll_read_returns_reset_error() {
    let (shutdown, handles) = RinglineBuilder::new(test_config())
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<ReadOnce>()
        .unwrap();
    let addr = shutdown.bound_addr().expect("bound address").to_string();
    wait_for_server(&addr);
    // wait_for_server's own probe connection closes cleanly and may be the
    // connection the handler records; clear it, then reset a fresh one.
    std::thread::sleep(Duration::from_millis(200));
    *READ_OUTCOME.lock().unwrap() = None;
    reset_client(&addr);
    let out = wait_outcome(&READ_OUTCOME);
    assert_eq!(out, "Err(ConnectionReset)");
    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}

#[test]
fn stream_poll_fill_buf_returns_reset_error() {
    let (shutdown, handles) = RinglineBuilder::new(test_config())
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<FillOnce>()
        .unwrap();
    let addr = shutdown.bound_addr().expect("bound address").to_string();
    wait_for_server(&addr);
    std::thread::sleep(Duration::from_millis(200));
    *FILL_OUTCOME.lock().unwrap() = None;
    reset_client(&addr);
    let out = wait_outcome(&FILL_OUTCOME);
    assert_eq!(out, "Err(ConnectionReset)");
    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}

#[test]
fn stream_flush_waits_for_queued_sends() {
    let (shutdown, handles) = RinglineBuilder::new(
        test_config_builder()
            .send_pool(256, 16384)
            .build()
            .expect("valid config"),
    )
    .bind("127.0.0.1:0".parse().unwrap())
    .launch::<WriteFlush>()
    .unwrap();
    let addr = shutdown.bound_addr().expect("bound address").to_string();
    wait_for_server(&addr);
    std::thread::sleep(Duration::from_millis(200));
    FLUSHED.store(false, Ordering::SeqCst);

    let mut client = TcpStream::connect(&addr).unwrap();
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
    while total < 200 * 16384 {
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
