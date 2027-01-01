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
use std::os::fd::AsFd;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, ConnCtx, ParseResult, RinglineBuilder, SinkFd};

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
                // Writes that do not fit are retried on POLLOUT.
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
                Ok(n) if n == len => {}
                Ok(n) => task_error(format!("forwarded {n} of {len}")),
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

/// A socket sink that reads slowly: 4 KiB, then a millisecond's pause. What
/// each connection read comes back on the channel at its end.
fn slow_sink() -> (
    SocketAddr,
    std::sync::mpsc::Receiver<Vec<u8>>,
    std::thread::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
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

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn case(file_sink: bool, keep_open: bool) {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    FILE_SINK.store(file_sink, Ordering::SeqCst);
    DONE.store(0, Ordering::SeqCst);
    TASK_ERRORS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clear();
    let dir = std::env::temp_dir().join(format!(
        "ringline-forward-after-fin-{}-{file_sink}-{keep_open}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("sink");
    *SINK_PATH.lock().unwrap() = Some(path.clone());
    let sink = (!file_sink).then(slow_sink);
    if let Some((addr, _, _)) = &sink {
        *SINK_ADDR.lock().unwrap() = Some(*addr);
    }
    let (runtime, handles) = RinglineBuilder::new(config(keep_open).build().expect("config"))
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<ForwardThenReply>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");
    let want_reply = reply();
    let mut failures = Vec::new();
    let mut total = 0;
    for len in [5usize, 60_000, 700_000] {
        BODY_LEN.store(len, Ordering::SeqCst);
        let data = body(len);
        for run in 0..runs() {
            let _ = std::fs::remove_file(&path);
            total += 1;
            let got = exchange(addr, &data);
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
                what.push(format!("sink holds {} of {len} bytes", sunk.len()));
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
