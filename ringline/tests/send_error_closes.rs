#![allow(clippy::manual_async_fn)]
//! A send that fails ends the connection, on both backends: bytes of it are
//! missing from the stream, so no later send may reach the peer after them.
//!
//! The peer resets the connection (`SO_LINGER` 0, then close). The task
//! sends until an awaited send fails, then checks that the connection has
//! ended: a further send is refused or fails, and a read sees the end.
//!
//! On either backend the reset also fails the connection's read side, so
//! this test passes on a runtime whose send-error paths left the connection
//! open; the io_uring unit test
//! `every_send_error_ends_the_connection` is the one that checks each send
//! completion's error path closes it. This one checks the behaviour a task
//! sees, end to end.
//!
//! On mio, after a write error the runtime can remove the connection's task
//! before it is polled again, so the task never records what it saw. The
//! task holds a guard whose `Drop` sets `ENDED`; on mio the test accepts the
//! task ending without a record, since the connection ended either way. On
//! io_uring the task is always polled again and must record.

use std::future::Future;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, ConnCtx, ParseResult, RinglineBuilder};

#[derive(Debug, Clone)]
struct Seen {
    /// The error of the first send that failed.
    first_error: Option<std::io::ErrorKind>,
    /// Whether a send after it was accepted and then reported success.
    later_send_ok: bool,
    /// What a read after the failed send returned (0 = the end).
    read_after: usize,
}

static SEEN: Mutex<Option<Seen>> = Mutex::new(None);

/// Set when the connection's task ends, run to completion or removed.
static ENDED: AtomicBool = AtomicBool::new(false);

struct EndGuard;

impl Drop for EndGuard {
    fn drop(&mut self) {
        ENDED.store(true, Ordering::SeqCst);
    }
}

struct Sender;

impl AsyncEventHandler for Sender {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async move {
            let _ended = EndGuard;
            if conn.with_data(|d| ParseResult::Consumed(d.len())).await == 0 {
                return;
            }
            let chunk = vec![b'x'; 16 * 1024];
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut first_error = None;
            while Instant::now() < deadline {
                let result = match conn.send(&chunk) {
                    Ok(fut) => fut.await.map(|_| ()),
                    Err(e) => Err(e),
                };
                if let Err(e) = result {
                    first_error = Some(e.kind());
                    break;
                }
            }
            let later_send_ok = match conn.send(b"after the gap") {
                Ok(fut) => fut.await.is_ok(),
                Err(_) => false,
            };
            let read_after = conn.with_data(|d| ParseResult::Consumed(d.len())).await;
            *SEEN.lock().unwrap() = Some(Seen {
                first_error,
                later_send_ok,
                read_after,
            });
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        Sender
    }
}

fn reset(stream: TcpStream) {
    use std::os::fd::AsRawFd;
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: `linger` is valid for the call and the fd is open.
    let rc = unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            (&raw const linger).cast(),
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0, "SO_LINGER");
    drop(stream);
}

#[test]
fn a_failed_send_ends_the_connection() {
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
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<Sender>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");

    let mut stream = TcpStream::connect(addr).expect("connect");
    stream.write_all(b"x").unwrap();
    // Take some of the stream so the sends are under way, then reset.
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut buf = [0u8; 4096];
    let _ = stream.read(&mut buf).expect("the sends started");
    reset(stream);

    let deadline = Instant::now() + Duration::from_secs(20);
    let seen = loop {
        // `ENDED` first: the task records `SEEN` before its guard drops, so
        // a record made at all is visible once `ENDED` is.
        let ended = ENDED.load(Ordering::SeqCst);
        if let Some(seen) = SEEN.lock().unwrap().clone() {
            break Some(seen);
        }
        if ended {
            break None;
        }
        assert!(Instant::now() < deadline, "the task did not finish");
        std::thread::sleep(Duration::from_millis(10));
    };
    let Some(seen) = seen else {
        // mio removed the task after the write error, before it was polled
        // again: the connection ended.
        assert!(
            cfg!(not(has_io_uring)),
            "the task ended without recording what it saw"
        );
        eprintln!("the task was removed before it recorded");
        runtime.shutdown();
        for h in handles {
            h.join().unwrap().unwrap();
        }
        return;
    };
    eprintln!("{seen:?}");
    assert!(seen.first_error.is_some(), "no send failed: {seen:?}");
    assert!(
        !seen.later_send_ok,
        "a send after the failed one succeeded: {seen:?}"
    );
    assert_eq!(seen.read_after, 0, "the read did not see the end: {seen:?}");

    runtime.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}
