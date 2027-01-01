//! A `forward_to` started in the poll the peer's FIN woke the task for (the
//! data and the FIN arrived in one batch, before the forward began) forwards
//! every byte the peer sent before its FIN, and a reply the task sends after
//! it arrives whole (RINGLINE-212, fault A). For a file sink and for a socket
//! sink that is read slowly, with `keep_open_after_peer_fin` off (the
//! default) and on.
//!
//! On io_uring, with the flag off, the FIN requested the close before the
//! forward started, and the forward write's completion saw the pending close
//! and returned without waking the task: the close was committed, the task
//! dropped, and the reply lost. A short write to a socket sink was not
//! resubmitted either, so the sink got a prefix.
//!
//! `RINGLINE_FIN_RUNS` sets the runs per size (default 20).
#![cfg(has_io_uring)]
#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsFd, AsRawFd};
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use std::sync::Arc;

use ringline::{
    AsyncEventHandler, ConfigBuilder, ConnCtx, ParseResult, RinglineBuilder, SinkFd, TlsConfig,
};

/// The tests share the handler's statics, so they run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

/// The sink is a file at `SINK_PATH` (else a socket to `SINK_ADDR`).
static FILE_SINK: AtomicBool = AtomicBool::new(true);
static SINK_PATH: Mutex<Option<PathBuf>> = Mutex::new(None);
static SINK_ADDR: Mutex<Option<SocketAddr>> = Mutex::new(None);
/// The body's length: what the task forwards.
static BODY_LEN: AtomicUsize = AtomicUsize::new(0);
/// What went wrong in the task, per run.
static TASK_ERRORS: Mutex<Vec<String>> = Mutex::new(Vec::new());
/// Connection tasks that have returned or been dropped.
static DONE: AtomicUsize = AtomicUsize::new(0);
/// What the last `forward_to` resolved with: the count it reported.
static FORWARDED: Mutex<Option<usize>> = Mutex::new(None);

const REPLY_LEN: usize = 100_000;
const HEADER: &[u8] = b"GO\n";

fn pattern(i: usize) -> u8 {
    (i.wrapping_mul(7).wrapping_add(13) % 251) as u8
}

fn body(len: usize) -> Vec<u8> {
    (0..len).map(pattern).collect()
}

fn reply() -> Vec<u8> {
    (0..REPLY_LEN).map(|i| (i % 241) as u8).collect()
}

fn runs() -> usize {
    std::env::var("RINGLINE_FIN_RUNS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20)
}

fn set_buf(fd: i32, opt: libc::c_int, n: i32) {
    let r = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            opt,
            &n as *const i32 as *const libc::c_void,
            std::mem::size_of::<i32>() as libc::socklen_t,
        )
    };
    assert_eq!(r, 0, "setsockopt");
}

struct CountDone;

impl Drop for CountDone {
    fn drop(&mut self) {
        DONE.fetch_add(1, Ordering::SeqCst);
    }
}

fn task_error(e: String) {
    TASK_ERRORS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .push(e);
}

enum Sink {
    File(std::fs::File),
    Socket(TcpStream),
}

/// Opens the sink, reads the header line, then (in the same poll as the
/// read that returned it: the body and the FIN are already in) forwards the
/// body, and replies.
struct ForwardThenReply;

impl AsyncEventHandler for ForwardThenReply {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async move {
            let _done = CountDone;
            let len = BODY_LEN.load(Ordering::SeqCst);
            let sink = if FILE_SINK.load(Ordering::SeqCst) {
                let path = SINK_PATH.lock().unwrap().clone().expect("sink path");
                Sink::File(std::fs::File::create(path).expect("create sink file"))
            } else {
                let addr = SINK_ADDR.lock().unwrap().expect("sink address");
                let s = TcpStream::connect(addr).expect("connect to sink");
                // A small send buffer: writes are short, or do not fit and
                // are retried on POLLOUT.
                set_buf(s.as_raw_fd(), libc::SO_SNDBUF, 4096);
                s.set_nonblocking(true).unwrap();
                Sink::Socket(s)
            };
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
                    task_error(format!("end of stream before the header: {line:?}"));
                    return;
                }
            }
            let sink_fd = match &sink {
                Sink::File(f) => SinkFd::file(f.as_fd()).expect("file sink"),
                Sink::Socket(s) => SinkFd::socket(s.as_fd()),
            };
            match conn.forward_to(&sink_fd, len).await {
                Ok(n) => {
                    *FORWARDED.lock().unwrap() = Some(n);
                    if n != len {
                        task_error(format!("forwarded {n} of {len}"));
                    }
                }
                Err(e) => task_error(format!("forward: {e}")),
            }
            match conn.send(&reply()) {
                Ok(f) => {
                    if let Err(e) = f.await {
                        task_error(format!("reply: {e}"));
                    }
                }
                Err(e) => task_error(format!("reply refused: {e}")),
            }
            drop(sink);
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        ForwardThenReply
    }
}

fn config(keep_open: bool) -> ConfigBuilder {
    ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .max_connections(8)
        .send_pool(64, 16 * 1024)
        .keep_open_after_peer_fin(keep_open)
}

fn tls_configs() -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    let cert = rustls::pki_types::CertificateDer::from(cert.cert);
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let server = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())
        .unwrap();
    let client = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    (Arc::new(server), Arc::new(client))
}

/// A socket sink that reads slowly: 4 KiB, then a millisecond's pause, with
/// a 4 KiB receive buffer. What
/// each connection read comes back on the channel at its end.
fn slow_sink() -> (
    SocketAddr,
    std::sync::mpsc::Receiver<Vec<u8>>,
    std::thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    set_buf(listener.as_raw_fd(), libc::SO_RCVBUF, 4096);
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let t = std::thread::spawn(move || {
        for sock in listener.incoming() {
            let Ok(mut sock) = sock else { return };
            sock.set_read_timeout(Some(Duration::from_secs(20)))
                .unwrap();
            let tx = tx.clone();
            std::thread::spawn(move || {
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    match sock.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                let _ = tx.send(got);
            });
        }
    });
    (addr, rx, t)
}

/// Writes the header, the body and the FIN at once, then reads the reply
/// to the server's end.
fn exchange(addr: SocketAddr, data: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut reader = stream.try_clone()?;
    let read = std::thread::spawn(move || -> std::io::Result<Vec<u8>> {
        let mut got = Vec::new();
        reader.read_to_end(&mut got)?;
        Ok(got)
    });
    let mut all = HEADER.to_vec();
    all.extend_from_slice(data);
    let wrote = stream
        .write_all(&all)
        .and_then(|()| stream.shutdown(Shutdown::Write));
    let got = read.join().unwrap();
    wrote?;
    got
}

/// As `exchange`, over TLS: after the handshake, the header, the body, the
/// peer's close_notify and its FIN are written at once. The server's
/// plaintext is read until it ends, cleanly or not.
fn exchange_tls(
    addr: SocketAddr,
    client: &Arc<rustls::ClientConfig>,
    data: &[u8],
) -> std::io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect(addr)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut tls =
        rustls::ClientConnection::new(client.clone(), "localhost".try_into().unwrap()).unwrap();
    while tls.is_handshaking() {
        tls.complete_io(&mut stream)?;
    }
    tls.set_buffer_limit(None);
    tls.writer().write_all(HEADER)?;
    tls.writer().write_all(data)?;
    tls.send_close_notify();
    let mut out = Vec::new();
    while tls.wants_write() {
        tls.write_tls(&mut out)?;
    }
    stream.write_all(&out)?;
    stream.shutdown(Shutdown::Write)?;
    let mut got = Vec::new();
    let mut buf = [0u8; 65536];
    let mut s = rustls::Stream::new(&mut tls, &mut stream);
    loop {
        match s.read(&mut buf) {
            Ok(0) => return Ok(got),
            Ok(n) => got.extend_from_slice(&buf[..n]),
            // The server's end without a close_notify: what came before
            // it is the reply.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(got),
            Err(e) => return Err(e),
        }
    }
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn case(file_sink: bool, keep_open: bool) {
    run_case(file_sink, keep_open, false, &[5, 60_000, 700_000]);
}

fn run_case(file_sink: bool, keep_open: bool, with_tls: bool, lens: &[usize]) {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    FILE_SINK.store(file_sink, Ordering::SeqCst);
    DONE.store(0, Ordering::SeqCst);
    TASK_ERRORS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clear();
    let dir = std::env::temp_dir().join(format!(
        "ringline-forward-after-fin-{}-{file_sink}-{keep_open}-{with_tls}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("sink");
    *SINK_PATH.lock().unwrap() = Some(path.clone());
    let sink = (!file_sink).then(slow_sink);
    if let Some((addr, _, _)) = &sink {
        *SINK_ADDR.lock().unwrap() = Some(*addr);
    }
    let (server_tls, client_tls) = tls_configs();
    let mut builder = config(keep_open);
    if with_tls {
        builder = builder
            .recv_accumulator_max(8 << 20)
            .tls(TlsConfig::new(server_tls));
    }
    let (runtime, handles) = RinglineBuilder::new(builder.build().expect("config"))
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<ForwardThenReply>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");
    let want_reply = reply();
    let mut failures = Vec::new();
    let mut total = 0;
    for &len in lens {
        BODY_LEN.store(len, Ordering::SeqCst);
        let data = body(len);
        for run in 0..runs() {
            let _ = std::fs::remove_file(&path);
            total += 1;
            *FORWARDED.lock().unwrap() = None;
            let got = if with_tls {
                exchange_tls(addr, &client_tls, &data)
            } else {
                exchange(addr, &data)
            };
            wait_until("the task to end", || DONE.load(Ordering::SeqCst) == total);
            let sunk = match &sink {
                None => std::fs::read(&path).unwrap_or_default(),
                Some((_, rx, _)) => rx.recv_timeout(Duration::from_secs(20)).unwrap_or_default(),
            };
            let mut what = Vec::new();
            match got {
                Ok(got) if got == want_reply => {}
                Ok(got) => what.push(format!("reply {} of {REPLY_LEN} bytes", got.len())),
                Err(e) => what.push(format!("reply: {e}")),
            }
            if sunk != data {
                let whole = sunk.iter().zip(&data).take_while(|(a, b)| a == b).count();
                what.push(format!(
                    "sink holds {} of {len} bytes, the first {whole} of them right",
                    sunk.len()
                ));
            }
            // The count `forward_to` reported is what the sink got.
            if let Some(n) = *FORWARDED.lock().unwrap()
                && n != sunk.len()
            {
                what.push(format!(
                    "forward_to reported {n}, the sink got {}",
                    sunk.len()
                ));
            }
            what.extend(
                TASK_ERRORS
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .drain(..),
            );
            if !what.is_empty() {
                failures.push(format!("{len} bytes, run {run}: {}", what.join("; ")));
            }
        }
    }
    runtime.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        failures.is_empty(),
        "{} of {total} runs failed: {failures:#?}",
        failures.len()
    );
}

#[test]
fn file_sink_flag_off() {
    case(true, false);
}

#[test]
fn file_sink_flag_on() {
    case(true, true);
}

#[test]
fn slow_socket_sink_flag_off() {
    case(false, false);
}

#[test]
fn slow_socket_sink_flag_on() {
    case(false, true);
}

/// TLS: the body, then the peer's close_notify and FIN, arrive while the
/// forward's writes are in flight. With the flag off, the close_notify
/// requested the close and stopped the forward: the write in flight was not
/// counted, the next one went to the offset already written, and the file
/// held a corrupt prefix while `forward_to` reported a short count.
const TLS_LENS: &[usize] = &[60_000, 2_000_000];

#[test]
fn tls_file_sink_flag_off() {
    run_case(true, false, true, TLS_LENS);
}

#[test]
fn tls_file_sink_flag_on() {
    run_case(true, true, true, TLS_LENS);
}

#[test]
fn tls_slow_socket_sink_flag_off() {
    run_case(false, false, true, TLS_LENS);
}

#[test]
fn tls_slow_socket_sink_flag_on() {
    run_case(false, true, true, TLS_LENS);
}
