//! Which application close sends a TLS close_notify before the end, as the
//! rustdoc of `ConnCtx::close` and `DriverCtx::close` states: on io_uring,
//! `ConnCtx::close` sends none (a rustls peer reads `UnexpectedEof` after
//! the bytes sent before the close), and `DriverCtx::close` sends one (a
//! clean end). On mio both send one. Either way, what was sent before the
//! close arrives.
#![allow(clippy::manual_async_fn)]

use std::future::Future;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ringline::{
    AsyncEventHandler, ConfigBuilder, ConnCtx, ConnToken, DriverCtx, ParseResult, RinglineBuilder,
    TlsConfig,
};

static SERIAL: Mutex<()> = Mutex::new(());
/// Close with `DriverCtx::close` (else `ConnCtx::close`).
static BY_DRIVER: AtomicBool = AtomicBool::new(false);
static TICK_CLOSE: Mutex<Option<ConnToken>> = Mutex::new(None);

const REPLY: &[u8] = b"before the close";

struct Handler;

impl AsyncEventHandler for Handler {
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async move {
            conn.with_data(|d| ParseResult::Consumed(d.len())).await;
            if let Ok(f) = conn.send(REPLY) {
                let _ = f.await;
            }
            if BY_DRIVER.load(Ordering::SeqCst) {
                *TICK_CLOSE.lock().unwrap() = Some(conn.token());
            } else {
                conn.close();
            }
            // The close is the application's, not the task's return.
            ringline::sleep(Duration::from_secs(5)).await;
        }
    }

    fn on_tick(&mut self, ctx: &mut DriverCtx<'_>) {
        if let Some(t) = TICK_CLOSE.lock().unwrap().take() {
            ctx.close(t);
        }
    }

    fn create_for_worker(_id: usize) -> Self {
        Handler
    }
}

fn tls_configs() -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    let cert = rustls::pki_types::CertificateDer::from(cert.cert);
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let server = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())
        .unwrap();
    let client = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    (Arc::new(server), Arc::new(client))
}

/// Returns, per run, the plaintext read and whether the end was clean (a
/// close_notify) rather than `UnexpectedEof`.
fn case(by_driver: bool) -> Vec<(Vec<u8>, bool)> {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    BY_DRIVER.store(by_driver, Ordering::SeqCst);
    let (server, client) = tls_configs();
    let config = ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .max_connections(4)
        .tick_timeout_us(1000)
        .tls(TlsConfig::new(server))
        .build()
        .expect("config");
    let (runtime, handles) = RinglineBuilder::new(config)
        .bind("127.0.0.1:0".parse().unwrap())
        .launch::<Handler>()
        .expect("launch");
    let addr = runtime.bound_addr().expect("bound address");
    let mut out = Vec::new();
    for _ in 0..4 {
        let mut sock = TcpStream::connect(addr).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
        let mut tls =
            rustls::ClientConnection::new(client.clone(), "localhost".try_into().unwrap()).unwrap();
        let mut s = rustls::Stream::new(&mut tls, &mut sock);
        s.write_all(b"x").unwrap();
        let mut got = Vec::new();
        let mut buf = [0u8; 4096];
        let clean = loop {
            match s.read(&mut buf) {
                Ok(0) => break true,
                Ok(n) => got.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break false,
                Err(e) => panic!("TLS read: {e}"),
            }
        };
        out.push((got, clean));
    }
    runtime.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
    out
}

#[test]
fn conn_ctx_close_tls_end() {
    // io_uring: no close_notify (`Driver::close_connection` queues none);
    // mio: `close_connection` sends one.
    let want_clean = cfg!(not(has_io_uring));
    for (got, clean) in case(false) {
        assert_eq!(got, REPLY);
        assert_eq!(clean, want_clean, "close_notify sent: {clean}");
    }
}

#[test]
fn driver_ctx_close_tls_end() {
    for (got, clean) in case(true) {
        assert_eq!(got, REPLY);
        assert!(clean, "DriverCtx::close sends a close_notify");
    }
}
