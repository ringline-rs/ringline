//! The TLS handshake limit at its real value, 60 s, through the public API.
//!
//! `#[ignore]`d because each test takes a minute; run them with
//! `cargo test -p ringline --test tls_handshake_timeout -- --ignored`
//! (and again with `--features force-mio`). The same scenarios run with the
//! limit shortened, and not ignored, in the crate's own unit tests
//! (`ringline/src/tls/handshake_deadline_tests.rs`): the shortened limit is a
//! test-only override that integration tests cannot reach.

use std::future::Future;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ringline::{
    AsyncEventHandler, ConfigBuilder, ConnCtx, ParseResult, RinglineBuilder, TlsClientConfig,
    TlsConfig,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

const LIMIT: Duration = Duration::from_secs(60);

fn certs() -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let key = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    (vec![CertificateDer::from(cert.cert)], key.into())
}

fn client_config(certs: &[CertificateDer<'static>]) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    for c in certs {
        roots.add(c.clone()).unwrap();
    }
    Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

fn base_config() -> ConfigBuilder {
    ConfigBuilder::new()
        .workers(1)
        .pin_to_core(false)
        .sq_entries(64)
        .recv_buffer(64, 4096)
        .send_pool(64, 16384)
        .max_connections(4)
}

struct Echo;

impl AsyncEventHandler for Echo {
    #[allow(clippy::manual_async_fn)]
    fn on_accept(&self, conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async move {
            loop {
                let n = conn
                    .with_data(|data| {
                        let _ = conn.send_nowait(data);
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

fn closed_by_server(stream: &mut TcpStream, wait: Duration) -> bool {
    match stream.set_read_timeout(Some(wait)) {
        Ok(()) => {}
        // macOS: the connection is already closed.
        Err(e) if cfg!(target_os = "macos") && e.raw_os_error() == Some(libc::EINVAL) => {
            return true;
        }
        Err(e) => panic!("set_read_timeout: {e}"),
    }
    let mut buf = [0u8; 64];
    match stream.read(&mut buf) {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) => !matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ),
    }
}

fn tls_echo(addr: SocketAddr, certs: &[CertificateDer<'static>]) -> Result<(), String> {
    let tcp = TcpStream::connect(addr).map_err(|e| format!("connect: {e}"))?;
    tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let conn = rustls::ClientConnection::new(
        client_config(certs),
        ServerName::try_from("localhost").unwrap(),
    )
    .unwrap();
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    tls.write_all(b"ping").map_err(|e| format!("write: {e}"))?;
    let mut buf = [0u8; 4];
    tls.read_exact(&mut buf).map_err(|e| format!("read: {e}"))?;
    if &buf != b"ping" {
        return Err(format!("echo mismatch: {buf:?}"));
    }
    Ok(())
}

/// With `max_connections(4)` and four clients that connect and send nothing,
/// a fifth client is closed on accept until the limit, and served after it.
#[test]
#[ignore = "takes the real 60 s handshake limit"]
fn four_silent_clients_release_their_slots_at_60s() {
    let (certs, key) = certs();
    let server = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs.clone(), key)
        .unwrap();
    let addr: SocketAddr = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    let config = base_config()
        .tls(TlsConfig::new(Arc::new(server)))
        .build()
        .unwrap();
    let (shutdown, handles) = RinglineBuilder::new(config)
        .bind(addr)
        .launch::<Echo>()
        .unwrap();

    let start = Instant::now();
    let mut silent: Vec<TcpStream> = (0..4).map(|_| TcpStream::connect(addr).unwrap()).collect();
    std::thread::sleep(Duration::from_secs(1));
    assert!(
        tls_echo(addr, &certs).is_err(),
        "a fifth client was served while four silent ones held every slot"
    );

    // Past the limit the slots are free again: a fifth client is served.
    std::thread::sleep(
        (start + LIMIT + Duration::from_secs(2)).saturating_duration_since(Instant::now()),
    );
    tls_echo(addr, &certs).expect("a client after the limit is served");
    eprintln!("fifth client served at {:?}", start.elapsed());

    // The four silent ones were closed at the limit.
    for s in &mut silent {
        let mut closed = false;
        while start.elapsed() < LIMIT + Duration::from_secs(10) {
            if closed_by_server(s, Duration::from_millis(200)) {
                closed = true;
                break;
            }
        }
        assert!(
            closed,
            "a silent client was not closed by {:?}",
            start.elapsed()
        );
        assert!(
            start.elapsed() >= LIMIT - Duration::from_secs(1),
            "a silent client was closed after {:?}, before the limit",
            start.elapsed()
        );
    }
    eprintln!("silent clients saw the close by {:?}", start.elapsed());

    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
}

static RESULT: Mutex<Option<(String, Duration)>> = Mutex::new(None);
static TARGET: Mutex<Option<SocketAddr>> = Mutex::new(None);

struct Connector;

impl AsyncEventHandler for Connector {
    #[allow(clippy::manual_async_fn)]
    fn on_accept(&self, _conn: ConnCtx) -> impl Future<Output = ()> + 'static {
        async {}
    }

    fn on_start(&self) -> Option<Pin<Box<dyn Future<Output = ()> + 'static>>> {
        let addr = TARGET.lock().unwrap().expect("target set");
        Some(Box::pin(async move {
            let start = Instant::now();
            let outcome = match ringline::connect_tls(addr, "localhost") {
                Ok(f) => match f.await {
                    Ok(_) => "connected".to_string(),
                    Err(e) => format!("{:?}", e.kind()),
                },
                Err(e) => format!("submit: {e}"),
            };
            *RESULT.lock().unwrap() = Some((outcome, start.elapsed()));
            let _ = ringline::request_shutdown();
        }))
    }

    fn create_for_worker(_id: usize) -> Self {
        Connector
    }
}

/// `connect_tls` to a server that accepts and never writes fails with
/// `TimedOut` at the limit.
#[test]
#[ignore = "takes the real 60 s handshake limit"]
fn connect_tls_to_a_silent_server_times_out_at_60s() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let holder = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut buf = [0u8; 4096];
        while matches!(s.read(&mut buf), Ok(n) if n > 0) {}
    });
    *TARGET.lock().unwrap() = Some(addr);

    let (certs, _) = certs();
    let config = base_config()
        .tls_client(TlsClientConfig::new(client_config(&certs)))
        .build()
        .unwrap();
    let (shutdown, handles) = RinglineBuilder::new(config).launch::<Connector>().unwrap();
    let give_up = Instant::now() + LIMIT + Duration::from_secs(20);
    while RESULT.lock().unwrap().is_none() && Instant::now() < give_up {
        std::thread::sleep(Duration::from_millis(100));
    }
    shutdown.shutdown();
    for h in handles {
        h.join().unwrap().unwrap();
    }
    holder.join().unwrap();

    let (outcome, took) = RESULT
        .lock()
        .unwrap()
        .take()
        .expect("the connect did not end within 80 s");
    eprintln!("connect_tls ended with {outcome} after {took:?}");
    assert_eq!(outcome, "TimedOut");
    assert!(
        took >= LIMIT - Duration::from_secs(1) && took < LIMIT + Duration::from_secs(5),
        "timed out after {took:?}"
    );
}
