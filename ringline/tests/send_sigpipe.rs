//! A send that the socket refuses with `EPIPE` must fail with an error, not
//! raise SIGPIPE.
//!
//! The client connects and closes at once. The handler reads to EOF, sends one
//! byte and waits for it, so the closed peer answers with a reset, then sends
//! again until a send fails (the reset can be late; see [`SendToResetPeer`]):
//! that send reaches the socket, which refuses it. On macOS the
//! refusal is `EPIPE`, the case that raises SIGPIPE, and the test asserts
//! it. On Linux the socket can refuse with `ECONNRESET` instead, which
//! raises no signal, so there the test checks only that the send fails and
//! the process survives. A send after
//! `shutdown_write` would not test this, because ringline refuses it before
//! any system call.
//!
//! The Rust runtime sets SIGPIPE to ignored before `main`; a process that resets
//! it to `SIG_DFL`, or a C program embedding ringline, is killed by one. This
//! binary restores the default disposition, so a regression kills the test
//! process (signal 13) instead of passing.
//!
//! Its own test binary, because signal disposition is process-wide.

#![cfg(any(target_os = "linux", target_os = "macos"))]
#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::net::TcpStream;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use ringline::{
    AsyncEventHandler, Config, ConfigBuilder, Connection, ParseResult, RinglineBuilder,
};

/// The result of the handler's last send, as an `io::ErrorKind` name, or
/// `"ok"`.
static OUTCOME: Mutex<Option<String>> = Mutex::new(None);

fn test_config() -> Config {
    ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .max_connections(16)
        .send_pool(16, 16384)
        .build()
        .expect("valid config")
}

fn record(result: std::io::Result<u32>) {
    let outcome = match result {
        Ok(_) => "ok".to_string(),
        Err(e) => format!("{:?}", e.kind()),
    };
    *OUTCOME.lock().unwrap() = Some(outcome);
}

/// How long the handler keeps sending for the reset to arrive. A reset lost
/// on loopback comes back only when the server retransmits the unacknowledged
/// byte, and the peer answers it with another reset.
const RESET_BOUND: Duration = Duration::from_secs(10);

/// How long the handler waits between sends while the reset has not
/// arrived.
const SEND_INTERVAL: Duration = Duration::from_millis(10);

/// Reads to EOF, then sends a byte at a time until a send fails, for at most
/// [`RESET_BOUND`].
///
/// The first byte draws the peer's reset. It usually arrives before that
/// send completes, so the second send is refused. A send that the socket
/// accepts because the reset has not arrived yet is not refused and returns
/// `Ok`; that happens when loopback drops a packet under load, as Linux's
/// per-CPU backlog does when it is full (RINGLINE-185: with 25% loss injected
/// on loopback, the client's RST was dropped, the kernel took the next byte,
/// and the reset arrived 835 ms later, answering the retransmission). So the
/// handler sends again rather than waiting a fixed time; the send the socket
/// refuses must fail.
struct SendToResetPeer;

impl AsyncEventHandler for SendToResetPeer {
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            while conn
                .with_data(|data| ParseResult::Consumed(data.len()))
                .await
                > 0
            {}
            let deadline = Instant::now() + RESET_BOUND;
            loop {
                let result = match conn.send(b"x") {
                    Ok(done) => done.await,
                    Err(e) => Err(e),
                };
                if result.is_err() || Instant::now() >= deadline {
                    record(result);
                    return;
                }
                ringline::sleep(SEND_INTERVAL).await;
            }
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        SendToResetPeer
    }
}

fn wait_for_outcome() -> String {
    let deadline = Instant::now() + RESET_BOUND + Duration::from_secs(20);
    loop {
        if let Some(o) = OUTCOME.lock().unwrap().take() {
            return o;
        }
        assert!(
            Instant::now() < deadline,
            "the handler never recorded a result"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn run<H: AsyncEventHandler>(client: impl FnOnce(TcpStream)) -> String {
    let (runtime, handles) = RinglineBuilder::new(test_config())
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<H>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");
    client(TcpStream::connect(addr).expect("connect"));
    let outcome = wait_for_outcome();
    runtime.shutdown();
    for h in handles {
        h.join().expect("worker panicked").expect("worker error");
    }
    outcome
}

#[test]
fn a_send_the_socket_refuses_fails_without_sigpipe() {
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };

    let outcome = run::<SendToResetPeer>(drop);
    #[cfg(target_vendor = "apple")]
    assert_eq!(outcome, "BrokenPipe", "a send to a reset peer");
    #[cfg(not(target_vendor = "apple"))]
    assert!(
        outcome == "BrokenPipe" || outcome == "ConnectionReset",
        "a send to a reset peer: {outcome}"
    );
}
