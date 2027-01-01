//! `ShardedClient` and `Pool` in `ringline-redis` each closes the connection it replaces when `connect_all` is called
//! again.
//!
//! `connect_all` connects every slot, even one that is already connected,
//! as a retry after an earlier `connect_all` failed part way does. A
//! replaced connection that was not closed leaked (with its slot in the
//! runtime) for the life of the process. Here `connect_all` is called more
//! times than `max_connections` allows without closing: each call must
//! succeed. A closed connection frees its slot at its close's completion,
//! so a call is retried for a while before it counts as failed.

#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::net::{SocketAddr, TcpListener};
use std::pin::Pin;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, ConnCtx, RinglineBuilder};
use ringline_redis::{Pool, PoolConfig, ShardedClient, ShardedConfig};

/// The tests share the handler's statics, so they run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());
static SETUP: Mutex<Option<(SocketAddr, usize)>> = Mutex::new(None);
/// Each `connect_all` call's outcome: `"ok"` or the last error.
static RESULTS: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Room for one pool's connection plus the one that replaces it, and one
/// still closing.
const MAX_CONNECTIONS: u32 = 3;
/// Well over `MAX_CONNECTIONS`.
const ROUNDS: usize = 8;

struct Handler;

impl AsyncEventHandler for Handler {
    fn on_accept(&self, _conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async {}
    }

    fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        let (addr, kind) = (*SETUP.lock().unwrap())?;
        Some(Box::pin(async move {
            let mut sharded = ShardedClient::new(ShardedConfig {
                servers: vec![addr],
                pool_size: 1,
                connect_timeout_ms: 1000,
                tls_server_name: None,
                password: None,
                username: None,
            });
            let mut pool = Pool::new(PoolConfig::new(addr, 1).connect_timeout_ms(1000));
            for _ in 0..ROUNDS {
                let deadline = Instant::now() + Duration::from_secs(5);
                let outcome = loop {
                    let r = match kind {
                        0 => sharded.connect_all().await.map_err(|e| format!("{e:?}")),
                        1 => pool.connect_all().await.map_err(|e| format!("{e:?}")),
                        _ => unreachable!(),
                    };
                    match r {
                        Ok(()) => break "ok".to_string(),
                        Err(e) if Instant::now() >= deadline => break e,
                        Err(_) => ringline::sleep(Duration::from_millis(10)).await,
                    }
                };
                RESULTS.lock().unwrap().push(outcome);
            }
            // Hold the clients (and their connections) until shut down.
            ringline::sleep(Duration::from_secs(30)).await;
        }))
    }

    fn create_for_worker(_id: usize) -> Self {
        Handler
    }
}

fn run(kind: usize, keep_open: bool) {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    *SETUP.lock().unwrap() = Some((listener.local_addr().unwrap(), kind));
    RESULTS.lock().unwrap().clear();
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .max_connections(MAX_CONNECTIONS)
        .keep_open_after_peer_fin(keep_open)
        .build()
        .unwrap();
    let (shutdown, handles) = RinglineBuilder::new(config)
        .launch::<Handler>()
        .expect("launch");
    // Accept and hold every connection; nothing is read or answered.
    let mut accepted = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(60);
    while RESULTS.lock().unwrap().len() < ROUNDS && Instant::now() < deadline {
        match listener.accept() {
            Ok((peer, _)) => accepted.push(peer),
            Err(_) => std::thread::sleep(Duration::from_millis(1)),
        }
    }
    shutdown.shutdown();
    for h in handles {
        let _ = h.join();
    }
    let results = RESULTS.lock().unwrap().clone();
    assert!(
        results.len() == ROUNDS && results.iter().all(|r| r == "ok"),
        "kind={kind} keep_open={keep_open}: {results:?}"
    );
}

#[test]
fn sharded_client_connect_all_again_closes_the_replaced_connection() {
    run(0, false);
    run(0, true);
}

#[test]
fn pool_connect_all_again_closes_the_replaced_connection() {
    run(1, false);
    run(1, true);
}
