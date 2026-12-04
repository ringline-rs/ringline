#![allow(clippy::manual_async_fn)]
//! What a `forward_to_conn` resolves with when its source ends before `len`:
//! `Ok(forwarded)` after the source's FIN, and `Err(ForwardError)` carrying
//! the count after a reset (L2 in
//! `docs/journal/2026-11-send-recv-paradigms-audit.md`). Both backends.
//!
//! The source is an outbound connection from the handler to a `std` listener
//! the test holds, so the test controls how it ends; the sink is the accepted
//! client connection, which also carries the forward's result back to the
//! test once the forward resolves.

mod common;

use std::future::Future;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::OnceLock;
use std::time::Duration;

use ringline::{AsyncEventHandler, ConfigBuilder, Connection, RinglineBuilder};

/// Bytes the source sends before it ends.
const PAYLOAD: usize = 10;

/// The source's backend address, one per test: `cargo test` runs both tests
/// in one process.
static FIN_BACKEND: OnceLock<SocketAddr> = OnceLock::new();
static RESET_BACKEND: OnceLock<SocketAddr> = OnceLock::new();

/// Forwards from an outbound connection to `BACKEND` into the accepted
/// client, then reports the result to the client as one byte (0 for `Ok`, 1
/// for `Err`), the count as a big-endian `u32`, and the errno as a
/// big-endian `i32` (0 for `Ok`, -1 for an error with no errno).
struct ForwardFromBackend<const RESET: bool>;

impl<const RESET: bool> AsyncEventHandler for ForwardFromBackend<RESET> {
    fn on_accept(&self, client: Connection) -> impl Future<Output = ()> + 'static {
        let backend_addr = *if RESET { &RESET_BACKEND } else { &FIN_BACKEND }
            .get()
            .expect("backend addr set");
        async move {
            let (mut client_tx, _client_rx) = client.split();
            let backend = match ringline::connect(backend_addr).await {
                Ok(c) => c,
                Err(_) => return,
            };
            let (_backend_tx, mut backend_rx) = backend.split();
            let result = backend_rx.forward_to_conn(&mut client_tx, 1 << 20).await;
            let (tag, forwarded, errno) = match &result {
                Ok(n) => (0u8, *n, 0),
                Err(e) => (1u8, e.forwarded(), e.error().raw_os_error().unwrap_or(-1)),
            };
            let mut report = [0u8; 9];
            report[0] = tag;
            report[1..5].copy_from_slice(&(forwarded as u32).to_be_bytes());
            report[5..9].copy_from_slice(&errno.to_be_bytes());
            let _ = client_tx.send(&report);
            // Keep the connection until the client has read the report.
            let _ = ringline::sleep(Duration::from_secs(5)).await;
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        ForwardFromBackend
    }
}

/// Close `stream` with a reset: `SO_LINGER` with a zero timeout.
fn reset(stream: TcpStream) {
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: a valid socket descriptor and a correctly sized option value.
    let rc = unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            &linger as *const libc::linger as *const libc::c_void,
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0, "setsockopt(SO_LINGER) failed");
    drop(stream);
}

/// Run one forward whose source sends `PAYLOAD` bytes and then ends with a
/// reset (`reset_source`) or a FIN, and return the handler's report.
fn run<const RESET: bool>(addr_slot: &OnceLock<SocketAddr>) -> (u8, u32, i32) {
    let backend = TcpListener::bind("127.0.0.1:0").expect("bind backend");
    addr_slot
        .set(backend.local_addr().expect("backend addr"))
        .expect("backend addr set once");

    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .max_connections(64)
        .send_pool(64, 16384)
        .build()
        .expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<ForwardFromBackend<RESET>>()
        .expect("launch");
    let proxy = runtime.bound_addr().expect("bound address");

    let mut client = TcpStream::connect(proxy).expect("connect proxy");
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let (mut source_peer, _) = backend.accept().expect("accept the handler's connect");

    source_peer.write_all(&[7u8; PAYLOAD]).unwrap();
    let mut got = [0u8; PAYLOAD];
    client
        .read_exact(&mut got)
        .expect("the forwarded bytes reach the client");
    assert_eq!(got, [7u8; PAYLOAD]);

    // The bytes are through, so the forward's count is `PAYLOAD` whichever
    // way the source ends.
    let _keep = if RESET {
        reset(source_peer);
        None
    } else {
        source_peer.shutdown(std::net::Shutdown::Write).unwrap();
        Some(source_peer)
    };

    let mut report = [0u8; 9];
    client
        .read_exact(&mut report)
        .expect("the handler reports the forward's result");
    let tag = report[0];
    let forwarded = u32::from_be_bytes(report[1..5].try_into().unwrap());
    let errno = i32::from_be_bytes(report[5..9].try_into().unwrap());

    drop(client);
    runtime.shutdown();
    common::join_workers(&runtime, handles);
    (tag, forwarded, errno)
}

/// A source that ends with a FIN resolves the forward `Ok` with the count.
#[test]
fn a_forward_whose_source_sends_fin_resolves_ok() {
    let (tag, forwarded, errno) = run::<false>(&FIN_BACKEND);
    assert_eq!(
        (tag, forwarded, errno),
        (0, PAYLOAD as u32, 0),
        "a FIN resolves Ok(forwarded)"
    );
}

/// A source that ends with a reset resolves the forward `Err`, carrying the
/// bytes forwarded before it and the read's `ECONNRESET`.
#[test]
fn a_forward_whose_source_resets_resolves_err_with_the_count() {
    let (tag, forwarded, errno) = run::<true>(&RESET_BACKEND);
    assert_eq!(
        (tag, forwarded, errno),
        (1, PAYLOAD as u32, libc::ECONNRESET),
        "a reset resolves Err with forwarded() and ECONNRESET"
    );
}
