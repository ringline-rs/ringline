//! `H2AsyncConn::connect` and `connect_with_timeout` close the connection
//! when the HTTP/2 setup fails after the TLS handshake.
//!
//! A server that completes the handshake and then sends close_notify (and
//! a FIN) before its SETTINGS fails `from_conn`. `Pool::client` reconnects
//! through these connects, so a connect that dropped the failed connection
//! without closing it leaked it (and its slot in the runtime) each time:
//! with `keep_open_after_peer_fin` on, the server's end closes nothing on
//! either backend. The server here refuses more connections than
//! `max_connections` that way and is then healthy: the pool must then
//! connect. Runs with the flag on and off, with and without a connect
//! timeout.

#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ringline::{AsyncEventHandler, ConfigBuilder, ConnCtx, RinglineBuilder, TlsClientConfig};
use ringline_http::{Pool, PoolConfig, Protocol};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

/// A self-signed certificate for `localhost` and its key, made for this
/// test only (`openssl req -x509 -newkey ec -pkeyopt
/// ec_paramgen_curve:P-256 -nodes -days 36500 -subj /CN=localhost -addext
/// subjectAltName=DNS:localhost -addext basicConstraints=critical,CA:FALSE`).
const CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBkTCCATigAwIBAgIUJn2oy1TLkU6U7URbHMgoQhdTOdkwCgYIKoZIzj0EAwIw
FDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI3MDEwMTAzMDIyNFoYDzIxMjYxMjA4
MDMwMjI0WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjO
PQMBBwNCAAQLAkNHr1lMZmXs2TDlS8Av30eDlBJbT0z8hTmyUAZfYGC0ntJFpqlC
ke5zwMtwyASv1FVVEK72QL8IKAw55VyVo2YwZDAdBgNVHQ4EFgQU2HT5o/WgVa4K
mXhLwQCPSqXmwUcwHwYDVR0jBBgwFoAU2HT5o/WgVa4KmXhLwQCPSqXmwUcwFAYD
VR0RBA0wC4IJbG9jYWxob3N0MAwGA1UdEwEB/wQCMAAwCgYIKoZIzj0EAwIDRwAw
RAIgLqfvXLatznJQyp22KM5z0k7JUMkMomgUFKR+QZvPlNYCIGqvCLCjcl9+61Jc
we+GBSzLfi81zbHSZ9OSM6WT7KDq
-----END CERTIFICATE-----
";
const KEY: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgdoVNwJMJtbycIbs0
gRxIu/Bo1blXyqNt0e/x7oynljahRANCAAQLAkNHr1lMZmXs2TDlS8Av30eDlBJb
T0z8hTmyUAZfYGC0ntJFpqlCke5zwMtwyASv1FVVEK72QL8IKAw55VyV
-----END PRIVATE KEY-----
";

/// The tests share the handler's statics, so they run one at a time.
static SERIAL: Mutex<()> = Mutex::new(());
static SETUP: Mutex<Option<(SocketAddr, u64)>> = Mutex::new(None);
/// Set once the pool has connected.
static CONNECTED: Mutex<bool> = Mutex::new(false);
/// Each failed attempt's error, for the assertion message.
static ERRORS: Mutex<Vec<String>> = Mutex::new(Vec::new());

const MAX_CONNECTIONS: u32 = 4;
/// Well over `MAX_CONNECTIONS`.
const REFUSALS: usize = 6;

struct Handler;

impl AsyncEventHandler for Handler {
    fn on_accept(&self, _conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async {}
    }

    fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        let (addr, timeout_ms) = (*SETUP.lock().unwrap())?;
        Some(Box::pin(async move {
            let mut pool = Pool::new(
                PoolConfig::new(addr, "localhost", Protocol::H2, 1).connect_timeout_ms(timeout_ms),
            );
            // Attempt until one connects; the test thread gives up first.
            loop {
                match pool.client().await {
                    Ok(_) => {
                        *CONNECTED.lock().unwrap() = true;
                        break;
                    }
                    Err(e) => ERRORS.lock().unwrap().push(format!("{e:?}")),
                }
                ringline::sleep(Duration::from_millis(20)).await;
            }
            // Hold the pool (and its connection) until shut down.
            ringline::sleep(Duration::from_secs(30)).await;
        }))
    }

    fn create_for_worker(_id: usize) -> Self {
        Handler
    }
}

fn server_config() -> Arc<rustls::ServerConfig> {
    let cert = CertificateDer::from_pem_slice(CERT.as_bytes()).unwrap();
    let key = PrivateKeyDer::from_pem_slice(KEY.as_bytes()).unwrap();
    Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap(),
    )
}

fn client_config() -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(CERT.as_bytes()).unwrap())
        .unwrap();
    Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// Complete the TLS handshake on `sock`.
fn handshake(config: &Arc<rustls::ServerConfig>, sock: &mut TcpStream) -> rustls::ServerConnection {
    let mut tls = rustls::ServerConnection::new(config.clone()).unwrap();
    while tls.is_handshaking() {
        if tls.complete_io(sock).is_err() {
            break;
        }
    }
    tls
}

/// Send SETTINGS and acknowledge the client's, then read until the end.
fn serve(config: Arc<rustls::ServerConfig>, mut sock: TcpStream) {
    let tls = handshake(&config, &mut sock);
    let mut stream = rustls::StreamOwned::new(tls, sock);
    // An empty SETTINGS frame, then a SETTINGS ACK.
    let frames = [
        0, 0, 0, 4, 0, 0, 0, 0, 0, //
        0, 0, 0, 4, 1, 0, 0, 0, 0,
    ];
    if stream.write_all(&frames).is_err() {
        return;
    }
    let mut buf = [0u8; 1024];
    while let Ok(n) = stream.read(&mut buf) {
        if n == 0 {
            break;
        }
    }
}

fn run(keep_open: bool, timeout_ms: u64) {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    *SETUP.lock().unwrap() = Some((listener.local_addr().unwrap(), timeout_ms));
    *CONNECTED.lock().unwrap() = false;
    ERRORS.lock().unwrap().clear();
    let server = server_config();
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .max_connections(MAX_CONNECTIONS)
        .keep_open_after_peer_fin(keep_open)
        .tls_client(TlsClientConfig::new(client_config()))
        .build()
        .unwrap();
    let (shutdown, handles) = RinglineBuilder::new(config)
        .launch::<Handler>()
        .expect("launch");
    // Refuse the first connections after the handshake, then serve. The
    // refused sockets stay open here, so the client's side is not reset.
    let mut refused = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(20);
    while !*CONNECTED.lock().unwrap() && Instant::now() < deadline {
        match listener.accept() {
            Ok((mut sock, _)) => {
                sock.set_nonblocking(false).unwrap();
                sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                if refused.len() < REFUSALS {
                    let mut tls = handshake(&server, &mut sock);
                    tls.send_close_notify();
                    while tls.wants_write() {
                        if tls.write_tls(&mut sock).is_err() {
                            break;
                        }
                    }
                    let _ = sock.shutdown(Shutdown::Write);
                    refused.push(sock);
                } else {
                    let server = server.clone();
                    std::thread::spawn(move || serve(server, sock));
                }
            }
            Err(_) => std::thread::sleep(Duration::from_millis(1)),
        }
    }
    shutdown.shutdown();
    for h in handles {
        let _ = h.join();
    }
    let connected = *CONNECTED.lock().unwrap();
    let mut errors = ERRORS.lock().unwrap().clone();
    let failed = errors.len();
    errors.dedup();
    assert!(
        connected,
        "keep_open={keep_open} timeout_ms={timeout_ms}: refused {} of {REFUSALS}; \
         {failed} attempts failed: {errors:?}",
        refused.len()
    );
}

#[test]
fn h2_pool_recovers_after_more_refusals_than_max_connections() {
    for keep_open in [false, true] {
        run(keep_open, 0);
    }
}

#[test]
fn h2_pool_with_connect_timeout_recovers_after_more_refusals_than_max_connections() {
    for keep_open in [false, true] {
        run(keep_open, 2000);
    }
}
