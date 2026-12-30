//! A connection whose peer closes first is still torn down when its task
//! returns, so its slot comes back. More connections than `max_connections`
//! are made one after another, each closed by the peer before the task
//! returns; the next connection must still be served.
//!
//! On the mio backend a peer's FIN (or a read error) marks the receive side
//! closed, and the close the returning task requested used to read that as
//! "already closing" and do nothing: the socket stayed open and the slot was
//! never released.

#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, ConnCtx, ParseResult, RinglineBuilder};

/// The tests share a counter, so they run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());

const MAX_CONNECTIONS: u32 = 4;
/// More connections than slots, each closed by its peer first.
const ROUNDS: usize = 4 * MAX_CONNECTIONS as usize;
const REPLY: &[u8] = b"bye";

/// Connection tasks that have returned.
static RETURNED: AtomicUsize = AtomicUsize::new(0);

struct CountReturn;

impl Drop for CountReturn {
    fn drop(&mut self) {
        RETURNED.fetch_add(1, Ordering::SeqCst);
    }
}

/// Reads until the peer's end of stream, then replies (the peer may have
/// gone already, so the send may fail) and returns, which closes the
/// connection.
struct ReplyAfterEof;

impl AsyncEventHandler for ReplyAfterEof {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async move {
            let _guard = CountReturn;
            loop {
                let n = conn.with_data(|d| ParseResult::Consumed(d.len())).await;
                if n == 0 {
                    break;
                }
            }
            let _ = conn.send_nowait(REPLY);
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        ReplyAfterEof
    }
}

/// Whether `reply` is what a peer that half-closed first should read before
/// the end of stream. On mio the reply the task sends after the EOF is
/// delivered. On io_uring the runtime closes the connection on the peer's
/// FIN when nothing is queued, before the task runs, so the reply is
/// dropped (#371); there the test checks only the end of stream and the
/// slot.
fn reply_ok(reply: &[u8]) -> bool {
    reply == REPLY || (cfg!(has_io_uring) && reply.is_empty())
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Send a request, shut down the write half, and read until the server's end
/// of stream. Returns what was read, or the error if the end never came.
fn half_close_round_trip(addr: SocketAddr) -> std::io::Result<Vec<u8>> {
    let mut client = TcpStream::connect(addr)?;
    client.set_read_timeout(Some(Duration::from_secs(5)))?;
    client.write_all(b"hello")?;
    client.shutdown(Shutdown::Write)?;
    let mut reply = Vec::new();
    client.read_to_end(&mut reply)?;
    Ok(reply)
}

#[derive(Clone, Copy)]
enum PeerClose {
    /// The peer closes the socket entirely.
    Full,
    /// The peer shuts down its write half and goes on reading.
    WriteHalf,
}

fn run(how: PeerClose) {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    RETURNED.store(0, Ordering::SeqCst);

    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .recv_buffer(16, 1024)
        .max_connections(MAX_CONNECTIONS)
        .send_pool(16, 16384)
        .build()
        .expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<ReplyAfterEof>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");

    let mut failure = None;
    for i in 0..ROUNDS {
        match how {
            PeerClose::Full => {
                let mut client = TcpStream::connect(addr).expect("connect");
                client.write_all(b"hello").expect("write");
                drop(client);
                // One connection at a time: wait for its task to return.
                wait_until(&format!("round {i}'s task to return"), || {
                    RETURNED.load(Ordering::SeqCst) > i
                });
            }
            PeerClose::WriteHalf => match half_close_round_trip(addr) {
                Ok(reply) if reply_ok(&reply) => {}
                other => {
                    failure = Some(format!("round {i}: {other:?}"));
                    break;
                }
            },
        }
    }

    // Whichever way the earlier peers closed, a new connection is served:
    // it reads the reply, then the end of stream.
    let probe = if failure.is_none() {
        Some(half_close_round_trip(addr))
    } else {
        None
    };

    runtime.shutdown();
    for h in handles {
        h.join().expect("worker panicked").expect("worker failed");
    }

    if let Some(failure) = failure {
        panic!("a half-closed peer did not get the reply and the end of stream: {failure}");
    }
    let probe = probe.unwrap();
    assert!(
        matches!(&probe, Ok(reply) if reply_ok(reply)),
        "after {ROUNDS} peer-first closes ({MAX_CONNECTIONS} slots), \
         a new connection was not served: {probe:?}"
    );
}

/// Peers that close their socket entirely before the task returns.
#[test]
fn peer_full_close_first_releases_the_slot() {
    run(PeerClose::Full);
}

/// Peers that shut down their write half and keep reading: each reads the
/// reply, then the end of stream, and the slot comes back.
#[test]
fn peer_write_half_close_first_gets_reply_then_end_and_releases_the_slot() {
    run(PeerClose::WriteHalf);
}
