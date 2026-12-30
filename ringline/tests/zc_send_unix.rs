//! A Unix-domain socket does not do zero-copy: `SendMsgZc` on one fails with
//! `-EOPNOTSUPP` having sent nothing. A guarded send there must go out with
//! plain `sendmsg`s and arrive whole, and the connection must stay usable for
//! later sends. On 0.6.12 the caller got the error and the connection stayed
//! open; ending a connection on any send error must not turn this into a
//! close.

#![cfg(all(target_os = "linux", has_io_uring))]
#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration;

use ringline::{
    AsyncEventHandler, ConfigBuilder, ConnCtx, GuardBox, ParseResult, RegionId, RinglineBuilder,
    SendGuard,
};

/// Guarded bytes: above `send_zc_threshold`, so the send is a `SendMsgZc`.
const GUARD_LEN: usize = 100_000;
const AFTER: &[u8] = b"after";

fn pattern(i: usize) -> u8 {
    (i.wrapping_mul(7).wrapping_add(13) % 251) as u8
}

struct VecGuard(Vec<u8>);

impl SendGuard for VecGuard {
    fn as_ptr_len(&self) -> (*const u8, u32) {
        (self.0.as_ptr(), self.0.len() as u32)
    }
    fn region(&self) -> RegionId {
        RegionId::UNREGISTERED
    }
}

fn guard() -> GuardBox {
    GuardBox::new(VecGuard((0..GUARD_LEN).map(pattern).collect()))
}

/// What the server's task saw, for the assertion message.
static RESULTS: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Waits for one byte, sends a guarded body and awaits a plain `send` after
/// it, then keeps the connection open until the peer closes it.
struct GuardThenSend;

impl AsyncEventHandler for GuardThenSend {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async move {
            if conn
                .with_data(|data| ParseResult::Consumed(data.len()))
                .await
                == 0
            {
                return;
            }
            let r = conn.send_parts().build(|b| b.guard(guard()).submit());
            RESULTS.lock().unwrap().push(format!("guarded: {r:?}"));
            let r = match conn.send(AFTER) {
                Ok(f) => f.await.map(|_| ()),
                Err(e) => Err(e),
            };
            RESULTS.lock().unwrap().push(format!("send: {r:?}"));
            while conn
                .with_data(|data| ParseResult::Consumed(data.len()))
                .await
                > 0
            {}
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        GuardThenSend
    }
}

fn sock_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("ringline-{name}-{}.sock", std::process::id()))
}

fn connect(path: &PathBuf) -> UnixStream {
    for _ in 0..500 {
        if let Ok(s) = UnixStream::connect(path) {
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            return s;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("could not connect to {}", path.display());
}

#[test]
fn a_guarded_send_on_a_unix_socket_is_sent_plain() {
    let path = sock_path("zc-unix");
    let _ = std::fs::remove_file(&path);
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .recv_buffer(16, 4096)
        .max_connections(16)
        .send_pool(16, 16384)
        .build()
        .expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind_unix(&path)
        .launch::<GuardThenSend>()
        .expect("launch");

    let mut stream = connect(&path);
    stream.write_all(b"x").unwrap();

    let mut got = vec![0u8; GUARD_LEN + AFTER.len()];
    let read = stream.read_exact(&mut got);
    let results = RESULTS.lock().unwrap().clone();
    read.unwrap_or_else(|e| panic!("not delivered in full: {e}; server saw {results:?}"));
    if let Some(i) = (0..GUARD_LEN).find(|&i| got[i] != pattern(i)) {
        panic!("guarded body differs at byte {i}");
    }
    assert_eq!(&got[GUARD_LEN..], AFTER, "the later send");

    // The server's task awaited the later send; give it a moment to record.
    for _ in 0..200 {
        if RESULTS.lock().unwrap().len() == 2 {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let results = RESULTS.lock().unwrap().clone();
    assert_eq!(results, ["guarded: Ok(())", "send: Ok(())"]);

    drop(stream);
    runtime.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
    let _ = std::fs::remove_file(&path);
}

static CHAIN_RESULTS: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Waits for one byte, sends a `send_chain` with a guard part and awaits it,
/// then tries a plain `send` and a read.
struct ChainWithGuard;

impl AsyncEventHandler for ChainWithGuard {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async move {
            if conn
                .with_data(|data| ParseResult::Consumed(data.len()))
                .await
                == 0
            {
                return;
            }
            let r = match conn.send_chain(|b| b.parts().guard(guard()).add().finish()) {
                Ok(f) => f.await.map(|_| ()),
                Err(e) => Err(e),
            };
            CHAIN_RESULTS
                .lock()
                .unwrap()
                .push(format!("chain: {:?}", r.map_err(|e| e.kind())));
            let r = match conn.send(AFTER) {
                Ok(f) => f.await.map(|_| ()),
                Err(e) => Err(e),
            };
            CHAIN_RESULTS
                .lock()
                .unwrap()
                .push(format!("send: {:?}", r.map_err(|e| e.kind())));
            let n = conn
                .with_data(|data| ParseResult::Consumed(data.len()))
                .await;
            CHAIN_RESULTS.lock().unwrap().push(format!("read: {n}"));
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        ChainWithGuard
    }
}

/// A `send_chain` link is never resubmitted, so a guard part on a
/// Unix-domain connection fails the chain with `EOPNOTSUPP` (or `ENOMEM`, see
/// below), and the failed chain ends the connection: a later send fails and
/// the read sees the end.
#[test]
fn a_chain_with_a_guard_on_a_unix_socket_fails_and_ends_the_connection() {
    let path = sock_path("zc-unix-chain");
    let _ = std::fs::remove_file(&path);
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .recv_buffer(16, 4096)
        .max_connections(16)
        .send_pool(16, 16384)
        .build()
        .expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind_unix(&path)
        .launch::<ChainWithGuard>()
        .expect("launch");

    let mut stream = connect(&path);
    stream.write_all(b"x").unwrap();
    let mut rest = Vec::new();
    let _ = stream.read_to_end(&mut rest);

    for _ in 0..500 {
        if CHAIN_RESULTS.lock().unwrap().len() == 3 {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let results = CHAIN_RESULTS.lock().unwrap().clone();
    eprintln!("{results:?}; peer read {} bytes", rest.len());
    assert_eq!(results.len(), 3, "the task did not finish: {results:?}");
    // `EOPNOTSUPP`, or `ENOMEM` when the pages are charged to
    // `RLIMIT_MEMLOCK` (Linux 6.15+) and do not fit: the charge is per user,
    // so other processes' pinned pages can refuse it first. Either fails the
    // chain.
    assert!(
        ["chain: Err(Unsupported)", "chain: Err(OutOfMemory)"].contains(&results[0].as_str()),
        "{results:?}"
    );
    assert!(results[1].starts_with("send: Err("), "{results:?}");
    assert_eq!(results[2], "read: 0");
    assert!(rest.is_empty(), "the peer got {} bytes", rest.len());

    drop(stream);
    runtime.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
    let _ = std::fs::remove_file(&path);
}
