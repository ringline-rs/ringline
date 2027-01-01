//! `ShardedClient` closes a connection whose read reported that the server
//! closed it. A server that answers one command and then ends each
//! connection, more times than `max_connections`, must not leave the client
//! unable to connect. With one connection per server, the command that reads
//! the server's end fails and the next one reconnects: commands alternate
//! between an answer and a failure, and never fail twice in a row. Runs with
//! `keep_open_after_peer_fin` on and off.

#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener};
use std::pin::Pin;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, ConnCtx, RinglineBuilder};

/// The tests share the handler's statics, so they run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());
static TARGET: Mutex<Option<SocketAddr>> = Mutex::new(None);
/// Each command's outcome, as `"hit"` or the error.
static RESULTS: Mutex<Vec<String>> = Mutex::new(Vec::new());
/// Well over `MAX_CONNECTIONS`: every other command uses up a connection.
const COMMANDS: usize = 12;
const MAX_CONNECTIONS: u32 = 4;

struct Handler;

impl AsyncEventHandler for Handler {
    fn on_accept(&self, _conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async {}
    }

    fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        let addr = TARGET.lock().unwrap().unwrap();
        Some(Box::pin(async move {
            let mut client = ringline_redis::ShardedClient::new(ringline_redis::ShardedConfig {
                servers: vec![addr],
                pool_size: 1,
                connect_timeout_ms: 1000,
                tls_server_name: None,
                password: None,
                username: None,
            });
            for _ in 0..COMMANDS {
                let r = match client.get("k").await {
                    Ok(Some(_)) => "hit".to_string(),
                    Ok(None) => "miss".to_string(),
                    Err(e) => format!("{e:?}"),
                };
                RESULTS.lock().unwrap().push(r);
                // Let the server's end of the connection arrive.
                ringline::sleep(Duration::from_millis(30)).await;
            }
        }))
    }

    fn create_for_worker(_id: usize) -> Self {
        Handler
    }
}

fn run(keep_open: bool) {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    *TARGET.lock().unwrap() = Some(listener.local_addr().unwrap());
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
    // Answer one command on each connection, then end it. The sockets stay
    // open here, so the client's side is not reset.
    let mut ended = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(10);
    while RESULTS.lock().unwrap().len() < COMMANDS && Instant::now() < deadline {
        match listener.accept() {
            Ok((mut peer, _)) => {
                peer.set_nonblocking(false).unwrap();
                peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
                let mut buf = [0u8; 256];
                let _ = peer.read(&mut buf);
                peer.write_all(b"$3\r\nabc\r\n").unwrap();
                peer.shutdown(Shutdown::Write).unwrap();
                ended.push(peer);
            }
            Err(_) => std::thread::sleep(Duration::from_millis(1)),
        }
    }
    shutdown.shutdown();
    for h in handles {
        let _ = h.join();
    }
    let results = RESULTS.lock().unwrap().clone();
    let hits = results.iter().filter(|r| *r == "hit").count();
    let failed_twice = results.windows(2).any(|w| w[0] != "hit" && w[1] != "hit");
    assert!(
        results.len() == COMMANDS && hits >= COMMANDS / 2 && !failed_twice,
        "keep_open={keep_open}: {results:?}"
    );
}

#[test]
fn survives_more_server_closes_than_max_connections_flag_on() {
    run(true);
}

/// Fails without the fix on mio, where the server's end closes nothing.
#[test]
fn survives_more_server_closes_than_max_connections_flag_off() {
    run(false);
}
