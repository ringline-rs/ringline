//! The portable driver on io_uring (`ringline_uring_backend`) keeps no
//! process descriptor for a connection: the process's open descriptors grow
//! by one per connection (the test's own client socket), not two.
//!
//! In its own test binary, so no other test opens descriptors while it
//! counts.
#![cfg(uring_engine_only)]
#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use ringline::{AsyncEventHandler, ConfigBuilder, Connection, ParseResult, RinglineBuilder};

struct Echo;

impl AsyncEventHandler for Echo {
    fn on_accept(&self, conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            let (mut tx, mut rx) = conn.split();
            loop {
                let n = rx
                    .with_data(|data| {
                        let _ = tx.send(data);
                        ParseResult::Consumed(data.len())
                    })
                    .await;
                if n == 0 {
                    break;
                }
            }
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        Echo
    }
}

const CONNECTIONS: usize = 200;

fn open_fds() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .expect("read /proc/self/fd")
        .count()
}

/// Open a connection and wait for its echo, so the server has registered it.
fn served(addr: std::net::SocketAddr, i: usize) -> TcpStream {
    let mut s = TcpStream::connect(addr).unwrap_or_else(|e| panic!("connect {i}: {e}"));
    s.set_read_timeout(Some(Duration::from_secs(10)))
        .expect("read timeout");
    let msg = (i as u32).to_le_bytes();
    s.write_all(&msg).expect("write");
    let mut back = [0u8; 4];
    s.read_exact(&mut back)
        .unwrap_or_else(|e| panic!("connection {i} was not served: {e}"));
    assert_eq!(back, msg, "connection {i}");
    s
}

#[test]
fn open_descriptors_do_not_grow_with_server_connections() {
    let config = ConfigBuilder::new()
        .workers(2)
        .pin_to_core(false)
        .sq_entries(256)
        .max_connections(256)
        .send_pool(256, 16384)
        .no_fs()
        .resolver_threads(0)
        .spawner_threads(0)
        .blocking_threads(1)
        .build()
        .expect("valid config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<Echo>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");

    // One connection on each worker first, so anything a worker opens on its
    // first connection is counted before the baseline.
    let warm: Vec<TcpStream> = (0..2).map(|i| served(addr, i)).collect();
    let before = open_fds();
    let streams: Vec<TcpStream> = (0..CONNECTIONS).map(|i| served(addr, 2 + i)).collect();
    let after = open_fds();
    let grown = after - before;
    // The client sockets account for `CONNECTIONS`; a server that kept a
    // process descriptor per connection would add as many again.
    assert!(
        grown <= CONNECTIONS + 8,
        "{grown} descriptors opened for {CONNECTIONS} connections \
         ({before} before, {after} after)"
    );
    assert!(grown >= CONNECTIONS, "the client sockets were not counted");

    drop(streams);
    drop(warm);
    runtime.shutdown();
    for h in handles {
        h.join().expect("worker panicked").expect("worker failed");
    }
}
