//! A connection that ends while its reply waits for room in the socket leaves
//! its worker serving. Each test runs one worker: the first client asks for a
//! reply larger than the socket buffers, so the server's send waits; the
//! connection then ends in one of several ways; a second client must get its
//! whole reply within a deadline.

#![allow(clippy::manual_async_fn)]

mod common;

use std::future::Future;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, Connection, ParseResult, RinglineBuilder};

/// Larger than a loopback connection's send and receive buffers together.
const REPLY: usize = 8 << 20;

/// A reply's send waited for room in the socket
/// (`SendCompletion::waited_for_room`). Under nextest each test runs in a
/// process of its own, so the flag is the test's; under `cargo test`
/// another test in this binary can set it.
static WAITED: AtomicBool = AtomicBool::new(false);

/// Why the server's send of the reply was refused, if it was, for the
/// client's failure message.
static REFUSED: Mutex<Option<String>> = Mutex::new(None);

/// Queue the reply, recording a refusal.
fn send_reply(conn: &mut Connection) -> Option<ringline::SendCompletion> {
    match conn.send(&vec![7u8; REPLY]) {
        Ok(sent) => Some(sent),
        Err(e) => {
            *REFUSED.lock().unwrap() = Some(e.to_string());
            None
        }
    }
}

/// Reads one `\n`-terminated request, queues the reply, and then reads
/// again: the read ends with the peer's FIN or an error.
struct BigReply;

impl AsyncEventHandler for BigReply {
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            let n = conn
                .with_data(|d| match d.iter().position(|&b| b == b'\n') {
                    Some(i) => ParseResult::Consumed(i + 1),
                    None => ParseResult::NeedMore,
                })
                .await;
            if n == 0 {
                return;
            }
            let sent = send_reply(&mut conn);
            let _ = conn.with_data(|d| ParseResult::Consumed(d.len())).await;
            if sent.is_some_and(|s| s.waited_for_room()) {
                WAITED.store(true, Ordering::SeqCst);
            }
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        BigReply
    }
}

/// Like [`BigReply`], but the task awaits the reply's send before it reads
/// again, so no read is parked while the reply waits for room.
struct AwaitedReply;

impl AsyncEventHandler for AwaitedReply {
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            let n = conn
                .with_data(|d| match d.iter().position(|&b| b == b'\n') {
                    Some(i) => ParseResult::Consumed(i + 1),
                    None => ParseResult::NeedMore,
                })
                .await;
            if n == 0 {
                return;
            }
            if let Some(mut sent) = send_reply(&mut conn) {
                let _ = (&mut sent).await;
                if sent.waited_for_room() {
                    WAITED.store(true, Ordering::SeqCst);
                }
            }
            let _ = conn.with_data(|d| ParseResult::Consumed(d.len())).await;
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        AwaitedReply
    }
}

/// Like [`BigReply`], but the task returns right after queuing the reply,
/// so the close waits for the reply to drain.
struct ReplyAndClose;

impl AsyncEventHandler for ReplyAndClose {
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            let n = conn
                .with_data(|d| match d.iter().position(|&b| b == b'\n') {
                    Some(i) => ParseResult::Consumed(i + 1),
                    None => ParseResult::NeedMore,
                })
                .await;
            if n > 0 {
                let _ = send_reply(&mut conn);
            }
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        ReplyAndClose
    }
}

fn launch<H: AsyncEventHandler>() -> (
    ringline::Runtime,
    Vec<std::thread::JoinHandle<Result<(), ringline::Error>>>,
    SocketAddr,
) {
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .max_connections(16)
        // A copied send takes send-pool slots for all its bytes at once on
        // io_uring, which refuses one wider than the pool: room for the
        // reply.
        .send_pool(1024, 16448)
        .build()
        .expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<H>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound");
    (runtime, handles, addr)
}

/// Connect, ask for the reply, and give the server time to fill the socket:
/// the reply does not fit in the socket buffers, and the tests that read it
/// to its end check that its send waited for room.
fn ask(addr: SocketAddr) -> TcpStream {
    let mut client = TcpStream::connect(addr).expect("connect");
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    client.write_all(b"go\n").expect("request");
    std::thread::sleep(Duration::from_millis(100));
    client
}

fn read_reply(client: &mut TcpStream) {
    let mut buf = vec![0u8; 1 << 20];
    let mut got = 0;
    while got < REPLY {
        match client.read(&mut buf) {
            Ok(0) => panic!(
                "EOF after {got} of {REPLY} bytes; the server's send: {:?}",
                REFUSED.lock().unwrap()
            ),
            Ok(n) => got += n,
            Err(e) => panic!(
                "read after {got} of {REPLY} bytes: {e}; the server's send: {:?}",
                REFUSED.lock().unwrap()
            ),
        }
    }
}

/// A second connection gets its whole reply within the deadline.
fn second_client_is_served(addr: SocketAddr) {
    let start = Instant::now();
    let mut client = ask(addr);
    read_reply(&mut client);
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "the second client took {:?}",
        start.elapsed()
    );
}

fn reset(client: TcpStream) {
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    let rc = unsafe {
        libc::setsockopt(
            client.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            (&raw const linger).cast(),
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0);
    drop(client);
}

/// The client reads the reply, then closes.
#[test]
fn after_a_reply_read_to_its_end() {
    let (runtime, handles, addr) = launch::<BigReply>();
    let mut first = ask(addr);
    read_reply(&mut first);
    drop(first);
    second_client_is_served(addr);
    runtime.shutdown();
    common::join_workers(&runtime, handles);
    assert!(
        WAITED.load(Ordering::SeqCst),
        "the reply never waited for room"
    );
}

/// The client resets the connection while the reply waits for room.
#[test]
fn after_a_reset_while_the_reply_waits() {
    let (runtime, handles, addr) = launch::<BigReply>();
    reset(ask(addr));
    second_client_is_served(addr);
    runtime.shutdown();
    common::join_workers(&runtime, handles);
}

/// The client half-closes while the reply waits, then reads it.
#[test]
fn after_a_fin_while_the_reply_waits() {
    let (runtime, handles, addr) = launch::<BigReply>();
    let mut first = ask(addr);
    first.shutdown(std::net::Shutdown::Write).unwrap();
    read_reply(&mut first);
    drop(first);
    second_client_is_served(addr);
    runtime.shutdown();
    common::join_workers(&runtime, handles);
}

/// The server's task returns with the reply waiting, so the close waits
/// for it to drain; the client reads it and the connection closes.
#[test]
fn after_a_close_that_waits_for_the_reply() {
    let (runtime, handles, addr) = launch::<ReplyAndClose>();
    let mut first = ask(addr);
    read_reply(&mut first);
    let mut rest = [0u8; 1];
    assert_eq!(first.read(&mut rest).expect("the FIN"), 0);
    second_client_is_served(addr);
    runtime.shutdown();
    common::join_workers(&runtime, handles);
}

/// The task awaits its reply's send, so no read is parked while it waits;
/// the client reads the reply, then closes.
#[test]
fn after_an_awaited_reply_read_to_its_end() {
    let (runtime, handles, addr) = launch::<AwaitedReply>();
    let mut first = ask(addr);
    read_reply(&mut first);
    drop(first);
    second_client_is_served(addr);
    runtime.shutdown();
    common::join_workers(&runtime, handles);
    assert!(
        WAITED.load(Ordering::SeqCst),
        "the reply never waited for room"
    );
}

/// As above, and the client resets the connection while the reply waits.
#[test]
fn after_a_reset_while_an_awaited_reply_waits() {
    let (runtime, handles, addr) = launch::<AwaitedReply>();
    reset(ask(addr));
    second_client_is_served(addr);
    runtime.shutdown();
    common::join_workers(&runtime, handles);
}
