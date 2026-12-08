//! After `shutdown_write`, every send entry point fails at once with
//! `BrokenPipe`, on both backends, before anything is queued. A send queued
//! before `shutdown_write` is delivered, and the FIN follows it.
//!
//! The calls are made in the same poll as `shutdown_write`, so a refusal that
//! came from the socket (a later completion) would show as `Ok` here.

#![cfg(any(target_os = "linux", target_os = "macos"))]
#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::io::{self, Read};
use std::net::TcpStream;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, Config, ConfigBuilder, Connection, RinglineBuilder, SendPart};

static OUTCOME: Mutex<Option<Vec<String>>> = Mutex::new(None);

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

fn kind<T>(r: io::Result<T>) -> String {
    match r {
        Ok(_) => "ok".to_string(),
        Err(e) => format!("{:?}", e.kind()),
    }
}

struct Handler;

impl AsyncEventHandler for Handler {
    fn on_accept(&self, mut conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            conn.send(b"a").expect("a send before shutdown_write");
            conn.shutdown_write();
            let results = vec![
                kind(conn.send(b"b")),
                kind(conn.send_parts().submit_batch(vec![SendPart::Copy(b"c")])),
                kind(conn.send_parts().build(|b| b.copy(b"d").submit())),
                kind(conn.forward_recv_buf(b"e")),
            ];
            *OUTCOME.lock().unwrap() = Some(results);
            ringline::sleep(Duration::from_millis(300)).await;
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        Handler
    }
}

#[test]
fn sends_after_shutdown_write_fail_at_once_and_a_queued_send_is_delivered() {
    let (runtime, handles) = RinglineBuilder::new(test_config())
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<Handler>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");
    let mut client = TcpStream::connect(addr).expect("connect");
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut got = Vec::new();
    client.read_to_end(&mut got).expect("read to EOF");

    let deadline = Instant::now() + Duration::from_secs(20);
    let results = loop {
        if let Some(r) = OUTCOME.lock().unwrap().take() {
            break r;
        }
        assert!(Instant::now() < deadline, "no result recorded");
        std::thread::sleep(Duration::from_millis(5));
    };
    runtime.shutdown();
    for h in handles {
        h.join().expect("worker panicked").expect("worker error");
    }

    assert_eq!(
        results,
        vec!["BrokenPipe"; 4],
        "send, submit_batch, build, forward_recv_buf after shutdown_write"
    );
    assert_eq!(got, b"a", "only the send queued before shutdown_write");
}
