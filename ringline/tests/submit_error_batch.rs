#![allow(clippy::manual_async_fn)]
//! Requests queued behind ones that fail while the kernel submits them
//! (`fs::remove` on an empty path, `ENOENT`, or on a path longer than
//! `PATH_MAX`, `ENAMETOOLONG`) complete: a send, a receive arm, a
//! connection's close and a file write pushed in the same task poll as 32
//! such removes all complete, and every remove resolves to its error and
//! frees its command slot. Two rounds run against a command slab with room
//! for one, so a slot a failing remove kept would fail the second round
//! (RINGLINE-196). On io_uring the engine sets `IORING_SETUP_SUBMIT_ALL`, so
//! they are submitted in one enter; on mio there is no submission step.
//! This test passes without the flag too, since the next enter submits the
//! requests left behind; `submit_error_tests` in
//! `backend/uring/engine/uring.rs` is the one that fails without it.

mod common;

use std::future::Future;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use ringline::fs::FsConfig;
use ringline::{AsyncEventHandler, Connection, ParseResult, RinglineBuilder};

/// Failing removes queued ahead of the other requests in each round.
const BAD_REMOVES: usize = 32;
/// Rounds, each against a command slab with room for one round.
const ROUNDS: usize = 2;

static PEER: OnceLock<SocketAddr> = OnceLock::new();
/// When the task had pushed the current round's requests.
static PUSHED: Mutex<Option<Instant>> = Mutex::new(None);
/// Per round, how long after the push the reply arrived and the write
/// completed.
type Latencies = Vec<(Duration, Duration)>;
/// What the task saw, or the first thing that went wrong.
static RESULT: Mutex<Option<Result<Latencies, String>>> = Mutex::new(None);

fn file_path(round: usize) -> PathBuf {
    std::env::temp_dir().join(format!(
        "ringline_submit_error_{}_{round}",
        std::process::id()
    ))
}

async fn round(round: usize) -> Result<(Duration, Duration), String> {
    let peer = *PEER.get().expect("peer");
    let mut conn = ringline::connect(peer)
        .await
        .map_err(|e| format!("connect: {e}"))?;
    let closer = ringline::connect(peer)
        .await
        .map_err(|e| format!("connect closer: {e}"))?;
    let file = ringline::fs::create(file_path(round))
        .map_err(|e| format!("create: {e}"))?
        .await
        .map_err(|e| format!("create: {e}"))?;

    // Everything below up to the first await is pushed in this one poll,
    // the failing removes first.
    let long = "a".repeat(5000);
    let mut removes = Vec::new();
    for i in 0..BAD_REMOVES {
        let path = if i % 2 == 0 { "" } else { long.as_str() };
        removes.push((
            i,
            ringline::fs::remove(path).map_err(|e| format!("remove {i}: {e}"))?,
        ));
    }
    drop(conn.send(b"x").map_err(|e| format!("send: {e}"))?);
    drop(closer);
    let write = ringline::fs::write_from(file, 0, vec![7u8; 4096]);
    let pushed = Instant::now();
    *PUSHED.lock().unwrap() = Some(pushed);

    // The receive arm is pushed when this read parks, in the same poll.
    let mut got = false;
    conn.with_data(|d| {
        if d.is_empty() {
            return ParseResult::NeedMore;
        }
        got = d[0] == b'y';
        ParseResult::Consumed(1)
    })
    .await;
    let reply = pushed.elapsed();
    if !got {
        return Err("no reply".into());
    }
    let (n, _) = write.await;
    let written = pushed.elapsed();
    if n.map_err(|e| format!("write: {e}"))? != 4096 {
        return Err("short write".into());
    }
    for (i, remove) in removes {
        let want = if i % 2 == 0 {
            libc::ENOENT
        } else {
            libc::ENAMETOOLONG
        };
        match remove.await {
            Err(e) if e.raw_os_error() == Some(want) => {}
            other => return Err(format!("remove {i}: {other:?}, wanted errno {want}")),
        }
    }
    ringline::fs::close(file).map_err(|e| format!("close: {e}"))?;
    Ok((reply, written))
}

async fn run() -> Result<Latencies, String> {
    let mut out = Vec::new();
    for r in 0..ROUNDS {
        out.push(round(r).await.map_err(|e| format!("round {r}: {e}"))?);
    }
    Ok(out)
}

struct Handler;

impl AsyncEventHandler for Handler {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async {}
    }

    fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        Some(Box::pin(async {
            let r = run().await;
            *RESULT.lock().unwrap() = Some(r);
            ringline::request_shutdown().ok();
        }))
    }

    fn create_for_worker(_id: usize) -> Self {
        Handler
    }
}

/// How long the peer waits for a connection or a byte before it gives up, so
/// a round that never connects or never sends fails the test instead of
/// hanging it.
const PEER_TIMEOUT: Duration = Duration::from_secs(20);

/// Accept one connection, waiting at most until `deadline`.
fn accept_by(listener: &TcpListener, deadline: Instant) -> Result<TcpStream, String> {
    loop {
        match listener.accept() {
            Ok((s, _)) => {
                s.set_nonblocking(false).map_err(|e| e.to_string())?;
                s.set_read_timeout(Some(PEER_TIMEOUT))
                    .map_err(|e| e.to_string())?;
                return Ok(s);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err("no connection".into());
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(format!("accept: {e}")),
        }
    }
}

/// Per round: answers the first connection's byte and reads the second to
/// its end, returning how long after the push its end arrived.
fn serve(listener: TcpListener) -> Result<Vec<Duration>, String> {
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let mut closes = Vec::new();
    for r in 0..ROUNDS {
        let deadline = Instant::now() + PEER_TIMEOUT;
        let mut a = accept_by(&listener, deadline).map_err(|e| format!("round {r}: {e}"))?;
        let mut b = accept_by(&listener, deadline).map_err(|e| format!("round {r}: {e}"))?;
        let mut byte = [0u8; 1];
        a.read_exact(&mut byte)
            .map_err(|e| format!("round {r}: read: {e}"))?;
        a.write_all(b"y")
            .map_err(|e| format!("round {r}: write: {e}"))?;
        let mut rest = Vec::new();
        b.read_to_end(&mut rest)
            .map_err(|e| format!("round {r}: read to end: {e}"))?;
        closes.push(PUSHED.lock().unwrap().expect("pushed").elapsed());
    }
    Ok(closes)
}

#[test]
fn requests_behind_ones_that_fail_at_submission_complete() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    PEER.set(listener.local_addr().unwrap()).unwrap();
    let peer = std::thread::spawn(move || serve(listener));

    // One round's removes, its create, write and close, and some room.
    let slots = BAD_REMOVES as u16 + 8;
    let config = ringline::ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(256)
        .cq_entries(1024)
        .max_connections(8)
        .fs(FsConfig::default().max_commands_in_flight(slots))
        .build()
        .expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .launch::<Handler>()
        .expect("launch failed");
    common::join_workers(&runtime, handles);
    let result = RESULT.lock().unwrap().take().expect("the task finished");
    for r in 0..ROUNDS {
        let _ = std::fs::remove_file(file_path(r));
    }
    // Before the peer is joined: after a failed round the peer may still be
    // waiting, for at most `PEER_TIMEOUT`.
    let rounds = result.unwrap();
    let closes = peer.join().unwrap().unwrap();
    for (r, ((reply, write), close)) in rounds.iter().zip(&closes).enumerate() {
        eprintln!(
            "round {r}, {BAD_REMOVES} failing removes queued first: reply after \
             {reply:?}, close seen after {close:?}, write after {write:?}"
        );
    }
}
