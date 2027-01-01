//! `Pool` and `ConfigBuilder::keep_open_after_peer_fin`: a pooled connection
//! that the server has closed is closed when the pool evicts it.
//!
//! With the flag on, the server's FIN only ends the connection's read half:
//! `is_alive()` turns false, but the connection stays open until a task
//! closes it. A pool that evicted such a connection without closing it
//! leaked it (and its slot in the runtime) for the life of the pool.
//!
//! `get_stream` (and the eviction it triggers) is io_uring only.
#![cfg(has_io_uring)]
#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::pin::Pin;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, ConnCtx, RinglineBuilder};
use ringline_redis::{Pool, PoolConfig};

static SERIAL: Mutex<()> = Mutex::new(());
static TARGET: Mutex<Option<SocketAddr>> = Mutex::new(None);
/// GETs the pool has completed.
static DONE: AtomicUsize = AtomicUsize::new(0);
/// GETs the pool makes; the server closes every connection after one reply.
const GETS: usize = 4;

struct Handler;

impl AsyncEventHandler for Handler {
    fn on_accept(&self, _conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async {}
    }

    fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        let addr = (*TARGET.lock().unwrap())?;
        Some(Box::pin(async move {
            let mut pool = Pool::new(PoolConfig::new(addr, 1));
            for _ in 0..GETS {
                match pool.get_stream("k").await {
                    Ok(Some(stream)) => {
                        let value = stream.collect().await.expect("collect");
                        assert_eq!(&value[..], b"abc");
                    }
                    other => panic!("get_stream: {:?}", other.map(|s| s.is_some())),
                }
                DONE.fetch_add(1, Ordering::SeqCst);
                // Let the FIN that follows each reply arrive before the next
                // checkout, which evicts the connection it ended.
                ringline::sleep(Duration::from_millis(50)).await;
            }
            // Hold the pool (and its last connection) until shut down.
            ringline::sleep(Duration::from_secs(30)).await;
        }))
    }

    fn create_for_worker(_id: usize) -> Self {
        Handler
    }
}

fn run(keep_open: bool) {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    *TARGET.lock().unwrap() = Some(listener.local_addr().unwrap());
    DONE.store(0, Ordering::SeqCst);
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .max_connections(16)
        .keep_open_after_peer_fin(keep_open)
        .build()
        .unwrap();
    let (shutdown, handles) = RinglineBuilder::new(config)
        .launch::<Handler>()
        .expect("launch");

    // Serve one GET per connection, then send the FIN.
    let mut served: Vec<TcpStream> = Vec::new();
    for _ in 0..GETS {
        let (mut s, _) = listener.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut buf = [0u8; 256];
        let _ = s.read(&mut buf).unwrap();
        s.write_all(b"$3\r\nabc\r\n").unwrap();
        s.shutdown(Shutdown::Write).unwrap();
        served.push(s);
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while DONE.load(Ordering::SeqCst) < GETS && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(DONE.load(Ordering::SeqCst), GETS, "the pool's GETs");

    // Every connection but the last has been evicted; each must be closed.
    let mut open = Vec::new();
    for (i, s) in served.iter_mut().take(GETS - 1).enumerate() {
        s.set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        let mut rest = Vec::new();
        if let Err(e) = s.read_to_end(&mut rest) {
            open.push((i, e.kind()));
        }
    }
    shutdown.shutdown();
    for h in handles {
        let _ = h.join();
    }
    assert!(
        open.is_empty(),
        "keep_open={keep_open}: evicted connections left open: {open:?}"
    );
}

#[test]
fn pool_closes_a_connection_the_server_ended_flag_on() {
    run(true);
}

#[test]
fn pool_closes_a_connection_the_server_ended_flag_off() {
    run(false);
}
