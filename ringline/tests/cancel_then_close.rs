//! `ConnCtx::cancel()` cancels the connection's receive and marks its
//! receive side closed without starting a close. `close_connection` and
//! `ConnCtx::close` took that mark for "already closing" and returned, so a
//! connection whose task cancelled and then closed or returned was never
//! closed: the peer never saw the end, and the slot and descriptor leaked
//! (RINGLINE-180). io_uring only: on mio `cancel()` is unsupported.

#![cfg(has_io_uring)]
#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use ringline::{AsyncEventHandler, ConfigBuilder, ConnCtx, ParseResult, RinglineBuilder};

/// Waits for one byte, sends a reply, cancels, then (on an `x`) closes
/// explicitly or (otherwise) returns, which closes the connection.
struct CancelThenEnd;

impl AsyncEventHandler for CancelThenEnd {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async move {
            let mut first = 0u8;
            if conn
                .with_data(|data| {
                    first = data[0];
                    ParseResult::Consumed(data.len())
                })
                .await
                == 0
            {
                return;
            }
            if let Ok(f) = conn.send(b"reply") {
                let _ = f.await;
            }
            conn.cancel().expect("cancel");
            if first == b'x' {
                conn.close();
            }
        }
    }
    fn create_for_worker(_id: usize) -> Self {
        CancelThenEnd
    }
}

fn run(trigger: u8) {
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .recv_buffer(16, 4096)
        .max_connections(4)
        .send_pool(16, 16384)
        .build()
        .expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<CancelThenEnd>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");

    // More connections than slots, one after another: each must be closed
    // for the next to get one.
    let mut ends = Vec::new();
    for _ in 0..8 {
        let mut stream = TcpStream::connect(addr).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        stream.write_all(&[trigger]).unwrap();
        let mut got = Vec::new();
        let end = stream.read_to_end(&mut got);
        ends.push((got, end.map_err(|e| e.kind())));
    }

    runtime.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
    for (i, (got, end)) in ends.iter().enumerate() {
        assert_eq!(got.as_slice(), b"reply", "connection {i}: {ends:?}");
        assert_eq!(*end, Ok(5), "connection {i} did not end: {ends:?}");
    }
}

#[test]
fn a_task_that_returns_after_cancel_closes_its_connection() {
    run(b'r');
}

#[test]
fn close_after_cancel_closes_the_connection() {
    run(b'x');
}
