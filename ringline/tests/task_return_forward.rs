//! A `forward_to_conn` running into a sink whose connection task returns
//! ends with `EPIPE`, and the sink's peer sees the end promptly
//! (RINGLINE-226).
//!
//! The sink's connection task splits the connection and leaves its halves
//! in a thread-local, where the source's connection task takes the sink's
//! `SendHalf` and forwards into it what its own peer keeps writing. The
//! sink's peer reads more slowly than the source's peer writes, so the
//! sink always has bytes queued. The sink's task then returns, which closes
//! the sink. Without the refusal on io_uring, each chunk of the forward was
//! accepted before the sink's queue drained, as a looping writer's send is,
//! and held the close open for as long as the source's peer wrote. (With a
//! sink peer that reads as fast as it can, the queue drained within about
//! 0.25 s and the forward then ended with `EPIPE` without the refusal too.)

#![allow(clippy::manual_async_fn)]

use std::cell::RefCell;
use std::future::Future;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use ringline::{
    AsyncEventHandler, ConfigBuilder, Connection, ParseResult, RecvHalf, RinglineBuilder, SendHalf,
};

/// The sink's connection task returns once this is set.
static GO: AtomicBool = AtomicBool::new(false);
/// When the sink's connection task returned.
static RETURNED_AT: Mutex<Option<Instant>> = Mutex::new(None);
/// How the forward ended, and when: its errno (`None` for `Ok` or an error
/// without one), the bytes it reports forwarded, and the time.
static FORWARD_END: Mutex<Option<(Option<i32>, usize, Instant)>> = Mutex::new(None);

thread_local! {
    /// The sink's halves, from its task to the source's (one worker).
    static SINK: RefCell<Option<(SendHalf, RecvHalf)>> = const { RefCell::new(None) };
}

/// How long the source's peer writes.
const WRITE_FOR: Duration = Duration::from_secs(3);
/// How soon after the return the forward must end and the sink's peer see
/// the end. Below `WRITE_FOR`, so a forward that holds the close fails.
const PROMPT: Duration = Duration::from_secs(2);
const RUNS: usize = 3;
const BYTE: u8 = 3;
/// The sink's peer reads at most `READ_LEN` bytes per `READ_PAUSE`, about
/// 64 MiB/s, below what the source's peer writes.
const READ_LEN: usize = 16384;
const READ_PAUSE: Duration = Duration::from_micros(250);

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

struct Forward;

impl AsyncEventHandler for Forward {
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            // The first byte names the connection: `S` the sink, `F` the
            // forward's source.
            let mut kind = 0;
            if conn
                .with_data(|d| {
                    kind = d[0];
                    ParseResult::Consumed(1)
                })
                .await
                == 0
            {
                return;
            }
            match kind {
                b'S' => {
                    SINK.with(|s| *s.borrow_mut() = Some(conn.split()));
                    while !GO.load(Ordering::SeqCst) {
                        ringline::sleep(Duration::from_millis(2)).await;
                    }
                    *lock(&RETURNED_AT) = Some(Instant::now());
                    // Return: the source's task holds the sink's halves.
                }
                b'F' => {
                    let (mut sink, _sink_rx) = SINK
                        .with(|s| s.borrow_mut().take())
                        .expect("the sink connected first");
                    let (_tx, mut rx) = conn.split();
                    let r = rx.forward_to_conn(&mut sink, 1 << 30).await;
                    let end = match r {
                        Ok(n) => (None, n),
                        Err(e) => (e.error().raw_os_error(), e.forwarded()),
                    };
                    *lock(&FORWARD_END) = Some((end.0, end.1, Instant::now()));
                }
                _ => {}
            }
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        Forward
    }
}

type Workers = Vec<std::thread::JoinHandle<Result<(), ringline::Error>>>;

#[test]
fn a_forward_into_a_sink_whose_task_returns_ends_with_epipe() {
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        // Small rings: a busy host can refuse the default ring's memory.
        .sq_entries(64)
        .cq_entries(1024)
        .max_connections(8)
        .tick_timeout_us(0)
        .build()
        .expect("valid config");
    let (runtime, handles): (_, Workers) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<Forward>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");
    for run in 0..RUNS {
        GO.store(false, Ordering::SeqCst);
        *lock(&RETURNED_AT) = None;
        *lock(&FORWARD_END) = None;
        let connect = || {
            let c = TcpStream::connect(addr).expect("connect");
            c.set_read_timeout(Some(WRITE_FOR * 3)).unwrap();
            c
        };
        let mut sink = connect();
        sink.write_all(b"S").unwrap();
        // The sink's halves are in place before the source's task looks.
        std::thread::sleep(Duration::from_millis(50));
        let mut source = connect();
        source.write_all(b"F").unwrap();
        let writer = std::thread::spawn(move || {
            let start = Instant::now();
            let chunk = [BYTE; 4096];
            while start.elapsed() < WRITE_FOR {
                if source.write_all(&chunk).is_err() {
                    break;
                }
            }
        });
        let reader = std::thread::spawn(move || {
            let mut got = Vec::new();
            let mut buf = vec![0u8; READ_LEN];
            let r = loop {
                match sink.read(&mut buf) {
                    Ok(0) => break Ok(()),
                    Ok(k) => got.extend_from_slice(&buf[..k]),
                    Err(e) => break Err(e.kind()),
                }
                std::thread::sleep(READ_PAUSE);
            };
            (got, r, Instant::now())
        });
        std::thread::sleep(Duration::from_millis(200));
        GO.store(true, Ordering::SeqCst);
        let (got, read, end) = reader.join().unwrap();
        writer.join().unwrap();
        let returned = lock(&RETURNED_AT).expect("the sink's task returned");
        let (errno, forwarded, ended) = lock(&FORWARD_END).expect("the forward ended");
        eprintln!(
            "run {run}: forward ended {:?} after the return with errno {errno:?} after \
             {forwarded} bytes; the sink's peer saw the end {:?} after it ({read:?}), \
             having {} bytes",
            ended.saturating_duration_since(returned),
            end.saturating_duration_since(returned),
            got.len()
        );
        assert_eq!(errno, Some(libc::EPIPE), "run {run}: the forward's end");
        assert!(
            ended.saturating_duration_since(returned) < PROMPT,
            "run {run}: the forward ended {:?} after the return",
            ended.saturating_duration_since(returned)
        );
        assert_eq!(read, Ok(()), "run {run}: the sink's peer saw a clean end");
        assert!(
            end.saturating_duration_since(returned) < PROMPT,
            "run {run}: the sink's peer saw the end {:?} after the return",
            end.saturating_duration_since(returned)
        );
        assert!(forwarded > 0, "run {run}: the forward moved bytes first");
        assert!(
            got.len() >= forwarded && got.iter().all(|&b| b == BYTE),
            "run {run}: the sink's peer got {} bytes; the forward completed {forwarded}",
            got.len()
        );
    }
    runtime.shutdown();
    for h in handles {
        h.join().expect("worker panicked").expect("worker failed");
    }
}
