//! `ShardedClient`, `Pool` and `ClusterClient` close a connection whose AUTH
//! failed.
//!
//! A server (or a load balancer in front of it) that accepts a connection
//! and ends it at AUTH, with or without `-ERR max number of clients
//! reached` first, must not leave the client unable to connect. The server
//! here refuses more connections than `max_connections` at AUTH and is then
//! healthy: the client must then work again. A client that dropped the
//! refused connection without closing it leaked it (and its slot in the
//! runtime): with `keep_open_after_peer_fin` on, the server's end closes
//! nothing on io_uring, and on mio it closes nothing with the flag on or off.
//! Runs with the flag on and off, with a bare FIN and with `-ERR` and a FIN.

#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::pin::Pin;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, ConnCtx, RinglineBuilder};
use ringline_redis::{
    ClusterClient, ClusterConfig, Pool, PoolConfig, ShardedClient, ShardedConfig,
};

/// The tests share the handler's statics, so they run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());
static SETUP: Mutex<Option<(SocketAddr, Kind)>> = Mutex::new(None);
/// Set once a GET has been answered.
static ANSWERED: Mutex<Option<String>> = Mutex::new(None);
/// Each failed attempt's error, for the assertion message.
static ERRORS: Mutex<Vec<String>> = Mutex::new(Vec::new());

const MAX_CONNECTIONS: u32 = 4;
/// Well over `MAX_CONNECTIONS`.
const REFUSALS: usize = 6;
const PASSWORD: &str = "pw";

#[derive(Clone, Copy, Debug)]
enum Kind {
    Sharded,
    Pool,
    Cluster,
}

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
                password: Some(PASSWORD.into()),
                username: None,
            });
            let mut pool = Pool::new(
                PoolConfig::new(addr, 1)
                    .connect_timeout_ms(1000)
                    .password(PASSWORD),
            );
            let mut cluster = ClusterClient::new(ClusterConfig {
                seeds: vec![addr],
                connect_timeout_ms: 1000,
                tls_server_name: None,
                password: Some(PASSWORD.into()),
                username: None,
            });
            let mut cluster_connected = false;
            // Attempt until one is answered; the test thread gives up first.
            loop {
                let r = match kind {
                    Kind::Sharded => sharded.get("k").await,
                    Kind::Pool => match pool.client().await {
                        Ok(mut c) => c.get("k").await,
                        Err(e) => Err(e),
                    },
                    Kind::Cluster => {
                        if !cluster_connected {
                            match cluster.connect().await {
                                Ok(()) => cluster_connected = true,
                                Err(e) => {
                                    ERRORS.lock().unwrap().push(format!("connect: {e:?}"));
                                }
                            }
                        }
                        if cluster_connected {
                            cluster.get("k").await
                        } else {
                            Ok(None)
                        }
                    }
                };
                match r {
                    Ok(Some(v)) => {
                        *ANSWERED.lock().unwrap() = Some(String::from_utf8_lossy(&v).into());
                        break;
                    }
                    Ok(None) => {}
                    Err(e) => ERRORS.lock().unwrap().push(format!("{e:?}")),
                }
                ringline::sleep(Duration::from_millis(20)).await;
            }
            // Hold the clients (and their connections) until shut down.
            ringline::sleep(Duration::from_secs(30)).await;
        }))
    }

    fn create_for_worker(_id: usize) -> Self {
        Handler
    }
}

/// The name of the first complete RESP command in `buf`, upper-cased, and
/// the bytes it took; `None` if `buf` holds no complete command yet.
fn parse_command(buf: &[u8]) -> Option<(String, usize)> {
    fn line(buf: &[u8], at: usize) -> Option<(&[u8], usize)> {
        let end = buf[at..].windows(2).position(|w| w == b"\r\n")? + at;
        Some((&buf[at..end], end + 2))
    }
    let (head, mut at) = line(buf, 0)?;
    let n: usize = std::str::from_utf8(head.strip_prefix(b"*")?)
        .ok()?
        .parse()
        .ok()?;
    let mut name = String::new();
    for i in 0..n {
        let (len, next) = line(buf, at)?;
        let len: usize = std::str::from_utf8(len.strip_prefix(b"$")?)
            .ok()?
            .parse()
            .ok()?;
        if buf.len() < next + len + 2 {
            return None;
        }
        if i == 0 {
            name = String::from_utf8_lossy(&buf[next..next + len]).to_uppercase();
        }
        at = next + len + 2;
    }
    Some((name, at))
}

/// Answer AUTH, CLUSTER SLOTS (this server owns every slot) and GET.
fn serve(mut peer: TcpStream, port: u16) {
    let slots = format!("*1\r\n*3\r\n:0\r\n:16383\r\n*2\r\n$9\r\n127.0.0.1\r\n:{port}\r\n");
    let mut buf = Vec::new();
    let mut chunk = [0u8; 512];
    loop {
        while let Some((name, used)) = parse_command(&buf) {
            buf.drain(..used);
            let reply: &[u8] = match name.as_str() {
                "CLUSTER" => slots.as_bytes(),
                "GET" => b"$3\r\nabc\r\n",
                _ => b"+OK\r\n",
            };
            if peer.write_all(reply).is_err() {
                return;
            }
        }
        match peer.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

fn run(kind: Kind, with_error: bool, keep_open: bool) {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    *SETUP.lock().unwrap() = Some((addr, kind));
    *ANSWERED.lock().unwrap() = None;
    ERRORS.lock().unwrap().clear();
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
    // Refuse the first connections at AUTH, then serve. The refused sockets
    // stay open here, so the client's side is not reset.
    let mut refused = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(20);
    while ANSWERED.lock().unwrap().is_none() && Instant::now() < deadline {
        match listener.accept() {
            Ok((mut peer, _)) => {
                peer.set_nonblocking(false).unwrap();
                if refused.len() < REFUSALS {
                    // Wait for the AUTH before ending the connection.
                    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                    let mut buf = [0u8; 256];
                    let _ = peer.read(&mut buf);
                    if with_error {
                        let _ = peer.write_all(b"-ERR max number of clients reached\r\n");
                    }
                    let _ = peer.shutdown(Shutdown::Write);
                    refused.push(peer);
                } else {
                    let port = addr.port();
                    std::thread::spawn(move || serve(peer, port));
                }
            }
            Err(_) => std::thread::sleep(Duration::from_millis(1)),
        }
    }
    shutdown.shutdown();
    for h in handles {
        let _ = h.join();
    }
    let answered = ANSWERED.lock().unwrap().clone();
    let mut errors = ERRORS.lock().unwrap().clone();
    let failed = errors.len();
    errors.dedup();
    assert_eq!(
        answered.as_deref(),
        Some("abc"),
        "{kind:?} with_error={with_error} keep_open={keep_open}: refused {} of {REFUSALS}; \
         {failed} attempts failed: {errors:?}",
        refused.len()
    );
}

fn run_all(kind: Kind) {
    for with_error in [false, true] {
        for keep_open in [false, true] {
            run(kind, with_error, keep_open);
        }
    }
}

#[test]
fn sharded_client_recovers_after_more_auth_refusals_than_max_connections() {
    run_all(Kind::Sharded);
}

#[test]
fn pool_recovers_after_more_auth_refusals_than_max_connections() {
    run_all(Kind::Pool);
}

#[test]
fn cluster_client_recovers_after_more_auth_refusals_than_max_connections() {
    run_all(Kind::Cluster);
}
