//! A TLS pool reconnects a slot whose connection the server closed cleanly
//! (close_notify, then FIN) while it sat idle, instead of handing out the
//! closed connection. The pool's liveness check reads `peer_closed()`; a TLS
//! connection receives with no reader only once the peer's FIN has arrived,
//! and then reads to the end, so the close is seen while the connection is
//! idle (RINGLINE-57).
//!
//! The stub server answers one GET on each connection and then closes it.

mod common;

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use ringline::{
    AsyncEventHandler, ConfigBuilder, Connection, ParseResult, RinglineBuilder, TlsClientConfig,
    TlsConfig,
};
use ringline_memcache::{Pool, PoolConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

fn generate_self_signed() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let key = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    (vec![CertificateDer::from(cert.cert)], key.into())
}

fn config_builder() -> ConfigBuilder {
    ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .max_connections(64)
        // One whole TLS record per slot, which the unbuffered engine needs.
        .send_pool(64, 16448)
}

fn wait_for_server(addr: &str) {
    for _ in 0..200 {
        if std::net::TcpStream::connect(addr).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("server did not start on {addr}");
}

const GET_K: &[u8] = b"get k\r\n";

/// Connections the stub server answered a GET on. `wait_for_server`'s probe
/// connections send nothing and are not counted.
static ANSWERED: AtomicUsize = AtomicUsize::new(0);

struct OneReplyServer;

impl AsyncEventHandler for OneReplyServer {
    #[allow(clippy::manual_async_fn)]
    fn on_accept(&self, conn: Connection) -> impl Future<Output = ()> + 'static {
        async move {
            let (mut tx, mut rx) = conn.split();
            let n = rx
                .with_data(|data| {
                    if data.len() < GET_K.len() {
                        return ParseResult::NeedMore;
                    }
                    let _ = tx.send(b"VALUE k 0 1\r\nv\r\nEND\r\n");
                    ParseResult::Consumed(GET_K.len())
                })
                .await;
            if n > 0 {
                ANSWERED.fetch_add(1, Ordering::SeqCst);
                // Wait 50 ms before closing, so the client reads the reply and
                // returns the connection to the pool before the FIN arrives.
                ringline::sleep(Duration::from_millis(50)).await;
            }
            tx.close();
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        OneReplyServer
    }
}

static SERVER_ADDR: OnceLock<SocketAddr> = OnceLock::new();
static RESULT: OnceLock<Result<(), String>> = OnceLock::new();

async fn run_client(addr: SocketAddr) -> Result<(), String> {
    let pool = Pool::new(PoolConfig::new(addr, 1).tls_server_name("localhost"));
    {
        let mut client = pool
            .client()
            .await
            .map_err(|e| format!("first client: {e}"))?;
        let v = client
            .get(b"k")
            .await
            .map_err(|e| format!("first get: {e}"))?;
        if v.as_ref().map(|v| v.data.as_ref()) != Some(b"v".as_slice()) {
            return Err(format!("first get: {v:?}"));
        }
    }
    // The connection went back into the pool alive.
    if pool.connected_count() != 1 {
        return Err("the first client was not returned alive".into());
    }
    // The server closes the connection, close_notify then FIN, 50 ms after
    // its reply. Give the client's worker time to see the close while the
    // client sits in the pool.
    ringline::sleep(Duration::from_millis(200)).await;
    let mut client = pool
        .client()
        .await
        .map_err(|e| format!("second client: {e}"))?;
    let v = client
        .get(b"k")
        .await
        .map_err(|e| format!("second get on the pooled connection: {e}"))?;
    if v.as_ref().map(|v| v.data.as_ref()) != Some(b"v".as_slice()) {
        return Err(format!("second get: {v:?}"));
    }
    Ok(())
}

struct ClientHandler;

impl AsyncEventHandler for ClientHandler {
    #[allow(clippy::manual_async_fn)]
    fn on_accept(&self, _conn: Connection) -> impl Future<Output = ()> + 'static {
        async {}
    }

    fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        let addr = *SERVER_ADDR.get().expect("server addr");
        Some(Box::pin(async move {
            RESULT.set(run_client(addr).await).ok();
            ringline::request_shutdown().ok();
        }))
    }

    fn create_for_worker(_id: usize) -> Self {
        ClientHandler
    }
}

// Under mio's poll selector the backend has no `ReadClosed`, so nothing
// reports a FIN behind unread bytes. The server's close_notify and FIN wait
// unread in the idle connection's socket, `is_alive()` stays true, the pool
// hands the connection out, and the second GET fails with "connection closed".
// The gate covers `force-mio` and targets other than Linux. It does not cover
// a Linux build host with a kernel below 6.8, where ringline also selects mio.
#[test]
#[cfg_attr(
    all(
        mio_unsupported_force_poll_poll,
        any(feature = "force-mio", not(target_os = "linux"))
    ),
    ignore = "mio's poll selector has no ReadClosed, so a FIN behind an unread close_notify is seen only when a read reaches it"
)]
fn a_tls_connection_closed_while_idle_is_reconnected_at_checkout() {
    let (certs, key) = generate_self_signed();
    let server = config_builder()
        .tls(
            TlsConfig::builder()
                .cert(certs.clone(), key)
                .build()
                .unwrap(),
        )
        .build()
        .expect("valid config");
    let (s_shutdown, s_handles) = RinglineBuilder::new(server)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<OneReplyServer>()
        .expect("server launch failed");
    let addr = s_shutdown.bound_addr().expect("bound address").to_string();
    wait_for_server(&addr);
    SERVER_ADDR.set(addr.parse().unwrap()).ok();

    let client = config_builder()
        .tls_client(
            TlsClientConfig::builder()
                .root_certificates(certs)
                .build()
                .unwrap(),
        )
        .build()
        .expect("valid config");
    let (c_shutdown, c_handles) = RinglineBuilder::new(client)
        .launch::<ClientHandler>()
        .expect("client launch failed");
    common::join_workers(&c_shutdown, c_handles);

    let result = RESULT.get().expect("client did not set result");
    if let Err(e) = result {
        panic!("{e}");
    }
    assert_eq!(
        ANSWERED.load(Ordering::SeqCst),
        2,
        "the slot reconnected once"
    );

    s_shutdown.shutdown();
    for h in s_handles {
        h.join().unwrap().unwrap();
    }
}
