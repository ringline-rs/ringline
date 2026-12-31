//! A task whose reply waits on something other than its own connection (a
//! timer here; another connection's I/O or a channel in practice, as in a
//! proxy waiting on its backend) still gets that reply to a peer that has
//! half-closed (`shutdown(SHUT_WR)`) and reads to the end of stream, as
//! `printf 'PING\r\n' | nc -N` does.
//!
//! On io_uring, the peer's FIN commits the Close at the end of the
//! event-loop pass that read it (#1207), and the task is dropped at the
//! Close's completion. A reply sent after that pass, from a poll that
//! something other than the connection woke, is refused or never made, and
//! the peer sees the end of stream with no reply.

#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use ringline::{AsyncEventHandler, ConfigBuilder, ConnCtx, ParseResult, RinglineBuilder};

static SERIAL: Mutex<()> = Mutex::new(());

/// Whether the task reads to the end of stream before it waits and replies
/// (true), or replies to the first bytes it reads, waiting meanwhile, so the
/// FIN arrives while it is parked on the timer (false).
static READ_TO_END_FIRST: AtomicBool = AtomicBool::new(false);

const WAIT: Duration = Duration::from_millis(50);
const RUNS: usize = 20;

struct ReplyAfterWait;

impl AsyncEventHandler for ReplyAfterWait {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async move {
            let mut request = Vec::new();
            loop {
                let n = conn
                    .with_data(|d| {
                        request.extend_from_slice(d);
                        ParseResult::Consumed(d.len())
                    })
                    .await;
                if n == 0 || (!READ_TO_END_FIRST.load(Ordering::SeqCst) && request.ends_with(b"\n"))
                {
                    break;
                }
            }
            // The reply waits on something other than this connection.
            ringline::sleep(WAIT).await;
            if let Ok(sending) = conn.send(&request) {
                let _ = sending.await;
            }
            // Then read to the end, as a request loop does, and return.
            while conn.with_data(|d| ParseResult::Consumed(d.len())).await != 0 {}
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        ReplyAfterWait
    }
}

fn run(read_to_end_first: bool) {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    READ_TO_END_FIRST.store(read_to_end_first, Ordering::SeqCst);
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .max_connections(4)
        .keep_open_after_peer_fin(true)
        .build()
        .unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let (shutdown, handles) = RinglineBuilder::new(config)
        .bind(addr)
        .launch::<ReplyAfterWait>()
        .unwrap();
    let mut lost = 0;
    for _ in 0..RUNS {
        let mut stream = loop {
            match TcpStream::connect(addr) {
                Ok(s) => break s,
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
            }
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream.write_all(b"PING\r\n").unwrap();
        stream.shutdown(Shutdown::Write).unwrap();
        let mut got = Vec::new();
        stream.read_to_end(&mut got).unwrap();
        if got != b"PING\r\n" {
            lost += 1;
        }
    }
    shutdown.shutdown();
    for h in handles {
        let _ = h.join();
    }
    assert_eq!(lost, 0, "{lost} of {RUNS} replies lost");
}

/// The FIN arrives while the task waits on a timer for its reply.
#[test]
fn reply_after_a_wait_that_the_fin_arrives_during() {
    run(false);
}

/// The task reads to the end of stream, then waits on a timer and replies.
#[test]
fn reply_after_a_wait_that_follows_the_end_of_stream() {
    run(true);
}
