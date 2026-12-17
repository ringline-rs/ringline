#![allow(clippy::manual_async_fn)]
//! How a UDP send's error reaches the caller, and when
//! `ringline/udp` `op=datagrams_sent` counts a send.
//!
//! On io_uring and in a `--cfg ringline_uring_backend` build, `send_to` returns
//! at submission. A send that fails in the kernel is reported by the socket's
//! next `send_to` or by `take_error`, and `DATAGRAMS_SENT` counts a send at its
//! successful completion. On mio outside `ringline_uring_backend`, `send_to`
//! returns its own send's error and counts a success at the call.
//!
//! The metrics are process-global, so this file's tests run one at a time
//! under `LOCK`, in their own binary.

use std::future::Future;
use std::net::{SocketAddr, UdpSocket};
use std::pin::Pin;
use std::sync::Mutex;
use std::time::Duration;

use ringline::{AsyncEventHandler, ConfigBuilder, Connection, RinglineBuilder, UdpSendError};

mod common;

static LOCK: Mutex<()> = Mutex::new(());

/// What the handler saw, in order.
static RESULTS: Mutex<Vec<String>> = Mutex::new(Vec::new());
/// Where the handler sends its good datagram.
static GOOD_PEER: Mutex<Option<SocketAddr>> = Mutex::new(None);

fn config() -> ringline::Config {
    ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .max_connections(16)
        .send_pool(64, 16384)
        .standalone_task_capacity(16)
        .tick_timeout_us(5_000)
        .build()
        .expect("valid config")
}

fn sent() -> u64 {
    ringline::metrics::UDP
        .value(ringline::metrics::udp::DATAGRAMS_SENT)
        .unwrap_or(0)
}

fn describe(r: &Result<(), UdpSendError>) -> String {
    match r {
        Ok(()) => "Ok".into(),
        Err(UdpSendError::Io(e)) => format!("Io({:?})", e.raw_os_error()),
        Err(e) => format!("{e:?}"),
    }
}

fn describe_taken(r: std::io::Result<Option<std::io::Error>>) -> String {
    match r {
        Ok(None) => "None".into(),
        Ok(Some(e)) => format!("Some({:?})", e.raw_os_error()),
        Err(e) => format!("Err({e})"),
    }
}

fn record(s: String) {
    RESULTS.lock().unwrap().push(s);
}

/// An IPv6 destination on an IPv4 socket: the kernel refuses the send with
/// `EAFNOSUPPORT`, on io_uring in its completion.
fn wrong_family() -> SocketAddr {
    "[::1]:9".parse().unwrap()
}

struct Sender;

impl AsyncEventHandler for Sender {
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {}
    }

    fn create_for_worker(_id: usize) -> Self {
        Sender
    }

    fn on_udp_bind(
        &self,
        udp: ringline::UdpSocket,
    ) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        Some(Box::pin(async move {
            let good = GOOD_PEER.lock().unwrap().expect("good peer");
            let settle = Duration::from_millis(100);
            let start = sent();

            // A failing send, then its report through `take_error`.
            record(describe(&udp.send_to(wrong_family(), b"bad")));
            ringline::sleep(settle).await;
            record(format!("sent {}", sent() - start));
            record(describe_taken(udp.take_error()));
            record(describe_taken(udp.take_error()));

            // A failing send, then its report through the next `send_to`,
            // which sends nothing; the one after that sends.
            record(describe(&udp.send_to(wrong_family(), b"bad")));
            ringline::sleep(settle).await;
            record(describe(&udp.send_to(good, b"lost")));
            record(describe(&udp.send_to(good, b"good")));
            ringline::sleep(settle).await;
            record(format!("sent {}", sent() - start));
            record("done".into());
        }))
    }
}

fn run_sender() -> (Vec<String>, Vec<Vec<u8>>) {
    RESULTS.lock().unwrap().clear();
    let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
    rx.set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    *GOOD_PEER.lock().unwrap() = Some(rx.local_addr().unwrap());

    let (runtime, handles) = RinglineBuilder::new(config())
        .bind_udp("127.0.0.1:0".parse().unwrap())
        .launch::<Sender>()
        .expect("launch");
    for _ in 0..500 {
        if RESULTS.lock().unwrap().last().is_some_and(|s| s == "done") {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut received = Vec::new();
    let mut buf = [0u8; 64];
    while let Ok(n) = rx.recv(&mut buf) {
        received.push(buf[..n].to_vec());
    }
    runtime.shutdown();
    common::join_workers(&runtime, handles);
    (RESULTS.lock().unwrap().clone(), received)
}

/// On io_uring and in a `--cfg ringline_uring_backend` build, a send that fails
/// in the kernel returns `Ok` at the call, is not counted as sent, and is
/// reported once: by `take_error`, or by the next `send_to`, which sends
/// nothing.
#[cfg(any(has_io_uring, uring_engine_only))]
#[test]
fn a_failed_udp_send_is_reported_by_a_later_call() {
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (results, received) = run_sender();
    let afnosupport = format!("Io({:?})", Some(libc::EAFNOSUPPORT));
    assert_eq!(
        results,
        vec![
            "Ok".to_string(),
            "sent 0".into(),
            format!("Some({:?})", Some(libc::EAFNOSUPPORT)),
            "None".into(),
            "Ok".into(),
            afnosupport,
            "Ok".into(),
            "sent 1".into(),
            "done".into(),
        ]
    );
    assert_eq!(received, vec![b"good".to_vec()]);
}

/// On mio outside `ringline_uring_backend`, each send returns its own error,
/// `take_error` has nothing (the error was the call's own, not the socket's),
/// and only the sends that succeeded are counted.
#[cfg(not(any(has_io_uring, uring_engine_only)))]
#[test]
fn a_failed_udp_send_is_returned_by_its_own_call() {
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (results, received) = run_sender();
    assert!(results[0].starts_with("Io("), "{results:?}");
    assert_eq!(results[1], "sent 0");
    assert_eq!(results[2], "None");
    assert_eq!(results[3], "None");
    assert!(results[4].starts_with("Io("), "{results:?}");
    assert_eq!(&results[5..], ["Ok", "Ok", "sent 2", "done"]);
    assert_eq!(received, vec![b"lost".to_vec(), b"good".to_vec()]);
}
