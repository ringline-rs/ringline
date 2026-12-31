//! `ConfigBuilder::keep_open_after_peer_fin`: with the flag on, the peer's
//! end of stream (its FIN, or on TLS its close_notify) ends the read half
//! and closes nothing. A reply that waits on another connection's I/O, or
//! (over TLS) on a timer, still reaches a peer that half-closed. The
//! connection still closes when the task returns, at once on a reset, and on
//! a send that fails because the peer closed fully. A half-open connection
//! whose task is idle does not spin the worker. With the flag off (the
//! default), io_uring drops the task after the peer's FIN, as before.
//!
//! See also `reply_after_peer_fin_woken_elsewhere.rs` (a reply after a
//! timer, plaintext).

#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, Config, ConfigBuilder, ConnCtx, ParseResult, RinglineBuilder};

/// The tests share the handler's statics, so they run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

/// What the connection task does; one of the `MODE_*` constants.
static MODE: AtomicU8 = AtomicU8::new(0);
/// Read the request line, ask the backend at `BACKEND` for the reply and
/// forward it, then read to the end and return.
const MODE_BACKEND: u8 = 0;
/// Read to the end, wait `WAIT`, reply with what was read, return.
const MODE_WAIT_THEN_REPLY: u8 = 1;
/// Read to the end (or the first line), then park for `PARK`.
const MODE_PARK: u8 = 2;
/// Read to the end, then send every 20 ms until a send fails, then park.
const MODE_SEND_UNTIL_FAIL: u8 = 3;
/// Read to the end, stay idle for `IDLE`, reply, return.
const MODE_IDLE_THEN_REPLY: u8 = 4;
/// io_uring: read the `GO\n` line, wait until the body and the FIN have been
/// read, `forward_to` the body to the sink at `BACKEND`, then reply `OK\r\n`.
#[cfg(has_io_uring)]
const MODE_FORWARD_THEN_REPLY: u8 = 5;
#[cfg(has_io_uring)]
const BODY_LEN: usize = 4096;

static BACKEND: Mutex<Option<SocketAddr>> = Mutex::new(None);
/// For `MODE_PARK`: stop at the first line rather than at the end.
static PARK_AT_LINE: AtomicBool = AtomicBool::new(false);
/// Connection tasks that have started.
static ACCEPTED: AtomicUsize = AtomicUsize::new(0);
/// Connection tasks that have returned or been dropped.
static DROPPED: AtomicUsize = AtomicUsize::new(0);
/// Connection tasks that have read the end of stream.
static SAW_END: AtomicUsize = AtomicUsize::new(0);
/// `MODE_SEND_UNTIL_FAIL`: sends that succeeded before the first failure,
/// and whether a send failed.
static SENDS_OK: AtomicUsize = AtomicUsize::new(0);
static SEND_FAILED: AtomicBool = AtomicBool::new(false);

const WAIT: Duration = Duration::from_millis(50);
const PARK: Duration = Duration::from_secs(10);
const IDLE: Duration = Duration::from_millis(700);

struct CountDrop;

impl Drop for CountDrop {
    fn drop(&mut self) {
        DROPPED.fetch_add(1, Ordering::SeqCst);
    }
}

/// Read until the end of stream, or (with `line`) until a full line; returns
/// what was read and whether the end was seen.
async fn read_request(conn: &ConnCtx, line: bool) -> (Vec<u8>, bool) {
    let mut request = Vec::new();
    loop {
        let n = conn
            .with_data(|d| {
                request.extend_from_slice(d);
                ParseResult::Consumed(d.len())
            })
            .await;
        if n == 0 {
            SAW_END.fetch_add(1, Ordering::SeqCst);
            return (request, true);
        }
        if line && request.ends_with(b"\n") {
            return (request, false);
        }
    }
}

async fn read_to_end(conn: &ConnCtx) {
    while conn.with_data(|d| ParseResult::Consumed(d.len())).await != 0 {}
}

struct Handler;

impl AsyncEventHandler for Handler {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async move {
            let _count = CountDrop;
            ACCEPTED.fetch_add(1, Ordering::SeqCst);
            match MODE.load(Ordering::SeqCst) {
                MODE_BACKEND => {
                    let (request, _) = read_request(&conn, true).await;
                    let backend = BACKEND.lock().unwrap().expect("backend address");
                    let Ok(connecting) = ringline::connect(backend) else {
                        return;
                    };
                    let Ok(upstream) = connecting.await else {
                        return;
                    };
                    if let Ok(sending) = upstream.send(&request) {
                        let _ = sending.await;
                    }
                    // The reply is woken by the backend connection's recv.
                    let (reply, _) = read_request(&upstream, true).await;
                    upstream.close();
                    if let Ok(sending) = conn.send(&reply) {
                        let _ = sending.await;
                    }
                    read_to_end(&conn).await;
                }
                MODE_WAIT_THEN_REPLY => {
                    let (request, _) = read_request(&conn, false).await;
                    ringline::sleep(WAIT).await;
                    if let Ok(sending) = conn.send(&request) {
                        let _ = sending.await;
                    }
                }
                MODE_PARK => {
                    let _ = read_request(&conn, PARK_AT_LINE.load(Ordering::SeqCst)).await;
                    ringline::sleep(PARK).await;
                }
                MODE_SEND_UNTIL_FAIL => {
                    let _ = read_request(&conn, false).await;
                    let chunk = vec![b'x'; 1024];
                    for _ in 0..250 {
                        ringline::sleep(Duration::from_millis(20)).await;
                        let ok = match conn.send(&chunk) {
                            Ok(sending) => sending.await.is_ok(),
                            Err(_) => false,
                        };
                        if !ok {
                            SEND_FAILED.store(true, Ordering::SeqCst);
                            break;
                        }
                        SENDS_OK.fetch_add(1, Ordering::SeqCst);
                    }
                    ringline::sleep(PARK).await;
                }
                MODE_IDLE_THEN_REPLY => {
                    let (request, _) = read_request(&conn, false).await;
                    ringline::sleep(IDLE).await;
                    if let Ok(sending) = conn.send(&request) {
                        let _ = sending.await;
                    }
                }
                #[cfg(has_io_uring)]
                MODE_FORWARD_THEN_REPLY => {
                    use std::os::fd::AsFd;
                    let mut line = Vec::new();
                    while !line.ends_with(b"\n") {
                        let n = conn
                            .with_data(|d| {
                                let take = d
                                    .iter()
                                    .position(|&b| b == b'\n')
                                    .map_or(d.len(), |p| p + 1);
                                line.extend_from_slice(&d[..take]);
                                ParseResult::Consumed(take)
                            })
                            .await;
                        if n == 0 {
                            return;
                        }
                    }
                    // The body and the FIN arrive meanwhile, and are read.
                    ringline::sleep(Duration::from_millis(100)).await;
                    let backend = BACKEND.lock().unwrap().expect("sink address");
                    let Ok(sink) = TcpStream::connect(backend) else {
                        return;
                    };
                    let sink_fd = ringline::SinkFd::socket(sink.as_fd());
                    let forwarded = conn.forward_to(&sink_fd, BODY_LEN).await;
                    if forwarded.as_ref().ok() != Some(&BODY_LEN) {
                        return;
                    }
                    if let Ok(sending) = conn.send(b"OK\r\n") {
                        let _ = sending.await;
                    }
                }
                _ => unreachable!(),
            }
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        Handler
    }
}

type Workers = Vec<std::thread::JoinHandle<Result<(), ringline::Error>>>;

fn builder(keep_open: bool) -> ConfigBuilder {
    ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .max_connections(4)
        .keep_open_after_peer_fin(keep_open)
}

/// Reset the statics, set the mode and launch.
fn launch(mode: u8, config: Config) -> (ringline::ShutdownHandle, Workers, SocketAddr) {
    MODE.store(mode, Ordering::SeqCst);
    ACCEPTED.store(0, Ordering::SeqCst);
    DROPPED.store(0, Ordering::SeqCst);
    SAW_END.store(0, Ordering::SeqCst);
    SENDS_OK.store(0, Ordering::SeqCst);
    SEND_FAILED.store(false, Ordering::SeqCst);
    PARK_AT_LINE.store(false, Ordering::SeqCst);
    let (shutdown, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<Handler>()
        .expect("launch");
    let addr = shutdown.bound_addr().expect("bound address");
    (shutdown, handles, addr)
}

fn stop(shutdown: ringline::ShutdownHandle, handles: Workers) {
    shutdown.shutdown();
    for h in handles {
        let _ = h.join();
    }
}

/// A reply arrives in about `WAIT`; a lost one fails its run after this.
const REPLY_TIMEOUT: Duration = Duration::from_secs(3);

fn connect(addr: SocketAddr) -> TcpStream {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match TcpStream::connect(addr) {
            Ok(s) => {
                s.set_read_timeout(Some(REPLY_TIMEOUT)).unwrap();
                return s;
            }
            Err(e) if Instant::now() < deadline => {
                let _ = e;
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("connect: {e}"),
        }
    }
}

fn wait_until(what: &str, within: Duration, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + within;
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The reply comes from a backend connection on the same worker: the task's
/// poll that sends it is woken by that connection's recv, after the client's
/// FIN has been read.
#[test]
fn reply_woken_by_another_connection_after_fin_is_delivered() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    const RUNS: usize = 20;
    let backend = TcpListener::bind("127.0.0.1:0").unwrap();
    *BACKEND.lock().unwrap() = Some(backend.local_addr().unwrap());
    let stop_backend = Arc::new(AtomicBool::new(false));
    let backend_thread = {
        let stop_backend = stop_backend.clone();
        backend.set_nonblocking(true).unwrap();
        std::thread::spawn(move || {
            while !stop_backend.load(Ordering::SeqCst) {
                let sock = match backend.accept() {
                    Ok((sock, _)) => sock,
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                };
                std::thread::spawn(move || {
                    sock.set_nonblocking(false).unwrap();
                    sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                    let mut reader = BufReader::new(sock);
                    let mut line = String::new();
                    if reader.read_line(&mut line).is_err() {
                        return;
                    }
                    // Long enough that the client's FIN is read first.
                    std::thread::sleep(WAIT);
                    let mut sock = reader.into_inner();
                    let _ = sock.write_all(format!("+{}", line.trim_start()).as_bytes());
                    // Wait for the proxy to close.
                    let mut rest = Vec::new();
                    let _ = sock.read_to_end(&mut rest);
                });
            }
        })
    };
    let (shutdown, handles, addr) = launch(MODE_BACKEND, builder(true).build().unwrap());
    let mut lost = Vec::new();
    for i in 0..RUNS {
        let mut stream = connect(addr);
        stream.write_all(b"PING\r\n").unwrap();
        stream.shutdown(Shutdown::Write).unwrap();
        let mut got = Vec::new();
        match stream.read_to_end(&mut got) {
            Ok(_) if got == b"+PING\r\n" => {}
            Ok(_) => lost.push(format!("run {i}: {got:?}")),
            Err(e) => lost.push(format!("run {i}: {e}")),
        }
    }
    stop(shutdown, handles);
    stop_backend.store(true, Ordering::SeqCst);
    backend_thread.join().unwrap();
    assert!(
        lost.is_empty(),
        "{} of {RUNS} replies lost: {lost:?}",
        lost.len()
    );
}

/// Over TLS: the request, the client's close_notify and its FIN, then a
/// reply the task sends after a timer.
#[test]
fn tls_reply_after_close_notify_and_fin_woken_by_a_timer_is_delivered() {
    tls_reply_after_close_notify_and_fin(false);
}

/// As above, with the request sent once the server has finished the
/// handshake, so the close_notify is read by an established connection and
/// not together with the handshake's end.
#[test]
fn tls_reply_after_close_notify_and_fin_on_an_established_connection_is_delivered() {
    tls_reply_after_close_notify_and_fin(true);
}

fn tls_reply_after_close_notify_and_fin(settled: bool) {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    const RUNS: usize = 20;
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
    let config = builder(true)
        .tls(ringline::TlsConfig::new(Arc::new(server)))
        .build()
        .unwrap();
    let (shutdown, handles, addr) = launch(MODE_WAIT_THEN_REPLY, config);
    let mut lost = Vec::new();
    for i in 0..RUNS {
        let result = (|| -> std::io::Result<Vec<u8>> {
            let mut sock = connect(addr);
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
                wait_until("the handshake to finish", Duration::from_secs(5), || {
                    ACCEPTED.load(Ordering::SeqCst) > i
                });
                // Let the task park on its read before the request comes.
                std::thread::sleep(Duration::from_millis(5));
            }
            tls.writer().write_all(b"hello")?;
            tls.send_close_notify();
            while tls.wants_write() {
                tls.write_tls(&mut sock)?;
            }
            sock.shutdown(Shutdown::Write)?;
            let mut reply = Vec::new();
            match rustls::Stream::new(&mut tls, &mut sock).read_to_end(&mut reply) {
                Ok(_) => Ok(reply),
                // The server closes without its own close_notify.
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(reply),
                Err(e) => Err(e),
            }
        })();
        match result {
            Ok(reply) if reply == b"hello" => {}
            Ok(reply) => lost.push(format!("run {i}: {reply:?}")),
            Err(e) => lost.push(format!("run {i}: {e}")),
        }
    }
    stop(shutdown, handles);
    assert!(
        lost.is_empty(),
        "{} of {RUNS} TLS replies lost: {lost:?}",
        lost.len()
    );
}

/// With the flag off (the default), io_uring closes the connection at the
/// peer's FIN and drops its task, wherever it is parked; the peer sees the
/// end at once. (mio does not close at a plaintext FIN, flag or not.)
#[cfg(has_io_uring)]
#[test]
fn flag_off_drops_the_task_after_the_peer_fin() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (shutdown, handles, addr) = launch(MODE_PARK, builder(false).build().unwrap());
    let mut stream = connect(addr);
    stream.write_all(b"PING\r\n").unwrap();
    stream.shutdown(Shutdown::Write).unwrap();
    let start = Instant::now();
    let mut got = Vec::new();
    stream.read_to_end(&mut got).unwrap();
    assert!(got.is_empty());
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "the peer saw the end late"
    );
    wait_until("the task to be dropped", Duration::from_secs(5), || {
        DROPPED.load(Ordering::SeqCst) == 1
    });
    stop(shutdown, handles);
}

/// With the flag on, the same task is not dropped at the FIN: it is still
/// parked, and the peer has not seen the end.
#[test]
fn flag_on_keeps_the_task_after_the_peer_fin() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (shutdown, handles, addr) = launch(MODE_PARK, builder(true).build().unwrap());
    let mut stream = connect(addr);
    stream.write_all(b"PING\r\n").unwrap();
    stream.shutdown(Shutdown::Write).unwrap();
    wait_until("the task to read the end", Duration::from_secs(5), || {
        SAW_END.load(Ordering::SeqCst) == 1
    });
    stream
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let mut buf = [0u8; 16];
    let err = stream
        .read(&mut buf)
        .expect_err("the connection should still be open");
    assert!(
        matches!(
            err.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ),
        "{err}"
    );
    assert_eq!(DROPPED.load(Ordering::SeqCst), 0);
    stop(shutdown, handles);
}

/// With the flag on, a peer that resets is closed at once and its task,
/// parked on a timer, is dropped. io_uring only: mio on this line does not
/// close on a read error, flag or not.
#[cfg(has_io_uring)]
#[test]
fn flag_on_reset_drops_the_task_at_once() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (shutdown, handles, addr) = launch(MODE_PARK, builder(true).build().unwrap());
    PARK_AT_LINE.store(true, Ordering::SeqCst);
    let mut stream = connect(addr);
    stream.write_all(b"PING\r\n").unwrap();
    wait_until("the task to start", Duration::from_secs(5), || {
        ACCEPTED.load(Ordering::SeqCst) == 1
    });
    // Give the task time to read the line and park on its timer.
    std::thread::sleep(Duration::from_millis(100));
    // SO_LINGER with a zero timeout: close sends a reset, not a FIN.
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    let rc = unsafe {
        libc::setsockopt(
            std::os::fd::AsRawFd::as_raw_fd(&stream),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            &linger as *const libc::linger as *const libc::c_void,
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0);
    drop(stream);
    wait_until("the task to be dropped", Duration::from_secs(3), || {
        DROPPED.load(Ordering::SeqCst) == 1
    });
    stop(shutdown, handles);
}

/// With the flag on, a peer that closes fully (not only its write half):
/// the task's first send after the FIN is accepted (the peer's kernel
/// answers it with a reset), a later one fails, and the failure closes the
/// connection, dropping the task (parked after the failed send on io_uring;
/// at the failed send on mio).
#[test]
fn flag_on_send_to_a_fully_closed_peer_fails_and_closes() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (shutdown, handles, addr) = launch(MODE_SEND_UNTIL_FAIL, builder(true).build().unwrap());
    let mut stream = connect(addr);
    stream.write_all(b"PING\r\n").unwrap();
    drop(stream);
    // mio fails the connection when its flush hits the error, and drops the
    // task before the failed send's poll: the task does not see the error
    // there (as on this line without the flag).
    wait_until("a send to fail", Duration::from_secs(8), || {
        SEND_FAILED.load(Ordering::SeqCst)
            || (cfg!(not(has_io_uring)) && DROPPED.load(Ordering::SeqCst) == 1)
    });
    assert!(
        SENDS_OK.load(Ordering::SeqCst) >= 1,
        "the first send after the peer's close should be accepted"
    );
    wait_until("the task to be dropped", Duration::from_secs(3), || {
        DROPPED.load(Ordering::SeqCst) == 1
    });
    stop(shutdown, handles);
}

/// The process's CPU time (user + system).
fn cpu_time() -> Duration {
    let mut usage: libc::rusage = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) }, 0);
    let tv = |t: libc::timeval| Duration::new(t.tv_sec as u64, t.tv_usec as u32 * 1000);
    tv(usage.ru_utime) + tv(usage.ru_stime)
}

/// With the flag on, a half-open connection whose task is idle (parked on a
/// timer after reading the end) does not spin the worker, and the reply it
/// sends afterwards arrives.
#[test]
fn flag_on_half_open_idle_task_does_not_spin() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (shutdown, handles, addr) = launch(MODE_IDLE_THEN_REPLY, builder(true).build().unwrap());
    let mut stream = connect(addr);
    stream.write_all(b"PING\r\n").unwrap();
    stream.shutdown(Shutdown::Write).unwrap();
    wait_until("the task to read the end", Duration::from_secs(5), || {
        SAW_END.load(Ordering::SeqCst) == 1
    });
    let before = cpu_time();
    let window = Duration::from_millis(500);
    std::thread::sleep(window);
    let used = cpu_time() - before;
    // A spinning worker uses about the whole window; an idle one, with the
    // default 1 ms tick, a few percent of it.
    assert!(
        used < window / 4,
        "the worker used {used:?} of CPU in {window:?} while the task was idle"
    );
    let mut got = Vec::new();
    stream.read_to_end(&mut got).unwrap();
    assert_eq!(got, b"PING\r\n");
    stop(shutdown, handles);
}

/// With the flag on, a half-open connection's slot is freed when its task
/// returns: more connections than `max_connections`, one after another,
/// each half-closed before the reply, all get their reply and the end.
#[test]
fn flag_on_slot_is_freed_when_the_task_returns() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    const RUNS: usize = 12;
    let config = builder(true).max_connections(2).build().unwrap();
    let (shutdown, handles, addr) = launch(MODE_WAIT_THEN_REPLY, config);
    for i in 0..RUNS {
        let mut stream = connect(addr);
        stream.write_all(b"PING\r\n").unwrap();
        stream.shutdown(Shutdown::Write).unwrap();
        let mut got = Vec::new();
        stream
            .read_to_end(&mut got)
            .unwrap_or_else(|e| panic!("run {i}: {e}"));
        assert_eq!(got, b"PING\r\n", "run {i}");
        wait_until("the task to return", Duration::from_secs(5), || {
            DROPPED.load(Ordering::SeqCst) > i
        });
    }
    stop(shutdown, handles);
}

/// RINGLINE-212 fault A, with the flag on: a `forward_to` started after the
/// peer's FIN has been read forwards the body that came before the FIN, and
/// a reply sent after it arrives. (With the flag off this reply is lost;
/// that is RINGLINE-212's to fix.)
#[cfg(has_io_uring)]
#[test]
fn flag_on_reply_after_a_forward_started_behind_the_fin_is_delivered() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    const RUNS: usize = 10;
    let sink = TcpListener::bind("127.0.0.1:0").unwrap();
    *BACKEND.lock().unwrap() = Some(sink.local_addr().unwrap());
    sink.set_nonblocking(true).unwrap();
    let stop_sink = Arc::new(AtomicBool::new(false));
    let sunk = Arc::new(AtomicUsize::new(0));
    let sink_thread = {
        let (stop_sink, sunk) = (stop_sink.clone(), sunk.clone());
        std::thread::spawn(move || {
            while !stop_sink.load(Ordering::SeqCst) {
                let Ok((mut sock, _)) = sink.accept() else {
                    std::thread::sleep(Duration::from_millis(2));
                    continue;
                };
                let sunk = sunk.clone();
                std::thread::spawn(move || {
                    sock.set_nonblocking(false).unwrap();
                    sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                    let mut got = Vec::new();
                    let _ = sock.read_to_end(&mut got);
                    if got.len() == BODY_LEN {
                        sunk.fetch_add(1, Ordering::SeqCst);
                    }
                });
            }
        })
    };
    let (shutdown, handles, addr) = launch(MODE_FORWARD_THEN_REPLY, builder(true).build().unwrap());
    let mut lost = Vec::new();
    for i in 0..RUNS {
        let mut stream = connect(addr);
        stream.write_all(b"GO\n").unwrap();
        std::thread::sleep(Duration::from_millis(10));
        stream.write_all(&vec![b'b'; BODY_LEN]).unwrap();
        stream.shutdown(Shutdown::Write).unwrap();
        let mut got = Vec::new();
        match stream.read_to_end(&mut got) {
            Ok(_) if got == b"OK\r\n" => {}
            Ok(_) => lost.push(format!("run {i}: {got:?}")),
            Err(e) => lost.push(format!("run {i}: {e}")),
        }
    }
    stop(shutdown, handles);
    wait_until(
        "the sink to read every body",
        Duration::from_secs(5),
        || sunk.load(Ordering::SeqCst) == RUNS,
    );
    stop_sink.store(true, Ordering::SeqCst);
    sink_thread.join().unwrap();
    assert!(
        lost.is_empty(),
        "{} of {RUNS} replies lost: {lost:?}",
        lost.len()
    );
}
