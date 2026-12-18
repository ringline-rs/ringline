//! The portable driver on io_uring (`ringline_uring_backend`) holds a
//! connection only in its worker's fixed file table, so `RLIMIT_NOFILE`
//! counts it once per process and not once per worker. This test lowers the
//! limit below `max_connections` times the worker count, launches, and
//! serves more connections at once than the limit would allow if each held
//! a process descriptor on the server side as well as on the client side.
//!
//! In its own test binary: it lowers the hard limit, which nothing in the
//! process can raise again.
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

const WORKERS: usize = 4;
const MAX_CONNECTIONS: u32 = 256;
/// Below `MAX_CONNECTIONS * WORKERS` (1024), which a launch that counts each
/// connection once per worker requires, and above the 384 one that counts it
/// once requires (`256 + 4 * 8 + 4 * 8 + 64`, with no fs and no UDP: the
/// connections, each worker's temporary descriptors, and the per-worker and
/// global overhead).
const NOFILE: u64 = 700;
/// Connections open at once: their client sockets alone fit under
/// `NOFILE`, but not with a server-side process descriptor each as well.
const CONNECTIONS: usize = 400;

fn set_nofile(limit: u64) {
    let rl = libc::rlimit {
        rlim_cur: limit,
        rlim_max: limit,
    };
    // SAFETY: `rl` outlives the call.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &rl) };
    assert_eq!(rc, 0, "setrlimit: {}", std::io::Error::last_os_error());
}

#[test]
fn connections_count_once_against_rlimit_nofile() {
    set_nofile(NOFILE);
    let config = ConfigBuilder::new()
        .workers(WORKERS)
        .pin_to_core(false)
        .sq_entries(256)
        .max_connections(MAX_CONNECTIONS)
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
        .expect("launch with RLIMIT_NOFILE below max_connections * workers");
    let addr = runtime.bound_addr().expect("bound address");

    let mut streams = Vec::with_capacity(CONNECTIONS);
    for i in 0..CONNECTIONS {
        let s = TcpStream::connect(addr).unwrap_or_else(|e| panic!("connect {i}: {e}"));
        s.set_read_timeout(Some(Duration::from_secs(10)))
            .expect("read timeout");
        streams.push(s);
    }
    // Every connection is open at once; each is served.
    for (i, s) in streams.iter_mut().enumerate() {
        let msg = (i as u32).to_le_bytes();
        s.write_all(&msg).expect("write");
        let mut back = [0u8; 4];
        s.read_exact(&mut back)
            .unwrap_or_else(|e| panic!("connection {i} was not served: {e}"));
        assert_eq!(back, msg, "connection {i}");
    }

    drop(streams);
    runtime.shutdown();
    for h in handles {
        h.join().expect("worker panicked").expect("worker failed");
    }
}
