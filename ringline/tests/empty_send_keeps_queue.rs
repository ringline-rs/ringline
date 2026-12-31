//! An empty send (an empty `send_parts` batch) must not cost the sends queued
//! behind it. On io_uring its completion carries 0, which the copy-send
//! handler used to treat as the end of the queue: it dropped every send
//! queued behind it and woke the waiter with `Ok(0)`, so the bytes never
//! reached the peer while later sends went out after the gap.
#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::Duration;

use ringline::{AsyncEventHandler, ConfigBuilder, ConnCtx, ParseResult, RinglineBuilder};

struct Handler;

impl AsyncEventHandler for Handler {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async move {
            conn.with_data(|d| ParseResult::Consumed(d.len())).await;
            let _ = conn.send_parts().build(|b| b.copy(b"").submit());
            conn.send_nowait(b"first ").unwrap();
            ringline::sleep(Duration::from_millis(100)).await;
            conn.send_nowait(b"second").unwrap();
            // Wait for the peer's FIN.
            while conn.with_data(|d| ParseResult::Consumed(d.len())).await != 0 {}
        }
    }

    fn create_for_worker(_: usize) -> Self {
        Handler
    }
}

#[test]
fn an_empty_send_keeps_the_sends_behind_it() {
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .max_connections(4)
        .build()
        .unwrap();
    let (rt, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<Handler>()
        .unwrap();
    let mut s = TcpStream::connect(rt.bound_addr().unwrap()).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(b"x").unwrap();
    let mut got = Vec::new();
    let mut buf = [0u8; 64];
    while got.len() < 12 {
        let n = s.read(&mut buf).unwrap();
        assert!(n > 0, "closed after {:?}", String::from_utf8_lossy(&got));
        got.extend_from_slice(&buf[..n]);
    }
    s.shutdown(Shutdown::Write).unwrap();
    let _ = s.read_to_end(&mut got);
    rt.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
    assert_eq!(got, b"first second");
}
